// Meaningful, stable stand-ins for PII (not secrets).
//
// A stand-in looks like a real value of the same kind, and keeps the role,
// shape and relationships of the value it replaces, so the model reasons
// about it as it would the real one and never suspects anything was swapped:
//
//   ticket ABC-1234             ->  RUG-8305     (same length, case, digits)
//   handle, username            ->  a pronounceable word of the same shape
//   Mark Smith                  ->  Doris Ellen  (other first names)
//   prod-pg-use1.acme.internal  ->  prod-pg-use1.otvi.internal (role words stay)
//   203.0.113.7 / 203.0.113.9   ->  241.18.5.7 / 241.18.5.9   (same /24 stays together)
//
// Stand-ins that looked like hashes (a label and six hex digits) read as
// corrupted data: a model rewrote a report five times to "repair" them.
//
// Every stand-in is an HMAC of the real value under a local random key, so:
// - the same value maps to the same stand-in for as long as the key lives,
// - nothing but the key and keyed hashes is written to disk (no table of
//   real values),
// - the model cannot reverse a stand-in without the key.
// The proxy keeps one key for every session, so a stand-in survives resume,
// fork and restart, and the prompt cache with it. The trade: a value has the
// same stand-in in every session, so a provider can tell that two sessions
// share one, though not what it is.
// Because they look real, stand-ins are found for swap-back by what this
// book minted, never by shape, and a new one is never a common word or a
// word already in the conversation. Network values keep reserved space
// (240.0.0.0/5, 2001:db8::/32, locally administered MACs), which reads as
// ordinary addresses. 240.0.0.0/5 instead of the IPv4 documentation ranges:
// those hold only three /24s, too few to keep one stand-in per subnet.

import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { COMMON_SECOND_WORDS } from "./common-words.ts";
import { FIRST_NAMES } from "./first-names.ts";
import { setting, stateDir } from "./names.ts";

export type AliasKind =
  "host" | "user" | "email" | "user-at-host" | "home" | "ipv4" | "ipv6" | "mac" | "label";

// Hostname and email-domain words that describe a role or a place, not an
// owner. They survive aliasing because they carry the meaning.
const ROLE_WORDS = new Set([
  "prod",
  "production",
  "prd",
  "stage",
  "staging",
  "stg",
  "dev",
  "devel",
  "development",
  "test",
  "testing",
  "qa",
  "uat",
  "sandbox",
  "demo",
  "preview",
  "db",
  "pg",
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "redis",
  "mongo",
  "mongodb",
  "elastic",
  "es",
  "kafka",
  "rabbitmq",
  "mq",
  "cache",
  "memcached",
  "web",
  "www",
  "api",
  "app",
  "apps",
  "svc",
  "service",
  "backend",
  "frontend",
  "admin",
  "auth",
  "sso",
  "idp",
  "ldap",
  "vault",
  "secrets",
  "lb",
  "proxy",
  "gw",
  "gateway",
  "ingress",
  "edge",
  "cdn",
  "static",
  "media",
  "files",
  "assets",
  "upload",
  "download",
  "vpn",
  "wg",
  "bastion",
  "jump",
  "ssh",
  "ftp",
  "sftp",
  "mail",
  "smtp",
  "imap",
  "mx",
  "ns",
  "dns",
  "ntp",
  "dhcp",
  "git",
  "ci",
  "cd",
  "build",
  "builder",
  "runner",
  "worker",
  "workers",
  "job",
  "jobs",
  "cron",
  "queue",
  "scheduler",
  "node",
  "nodes",
  "master",
  "primary",
  "secondary",
  "replica",
  "standby",
  "backup",
  "archive",
  "restore",
  "monitor",
  "monitoring",
  "metrics",
  "grafana",
  "prometheus",
  "alert",
  "alerts",
  "log",
  "logs",
  "logging",
  "trace",
  "tracing",
  "nas",
  "san",
  "storage",
  "s3",
  "minio",
  "k8s",
  "kube",
  "kubernetes",
  "cluster",
  "control",
  "docker",
  "registry",
  "vm",
  "host",
  "hv",
  "router",
  "switch",
  "ap",
  "wifi",
  "printer",
  "camera",
  "iot",
  "home",
  "office",
  "lab",
  "desktop",
  "laptop",
  "workstation",
  "server",
  "srv",
  "internal",
  "int",
  "ext",
  "external",
  "corp",
  "lan",
  "local",
  "localdomain",
  "private",
  "public",
  "arpa",
  "intranet",
  "eu",
  "us",
  "uk",
  "de",
  "fr",
  "ca",
  "au",
  "jp",
  "cn",
  "in",
  "br",
  "asia",
  "emea",
  "apac",
  "amer",
  "east",
  "west",
  "north",
  "south",
  "central",
  "use1",
  "use2",
  "usw1",
  "usw2",
  "euw1",
  "euc1",
  "com",
  "net",
  "org",
  "io",
  "co",
  "info",
  "biz",
  "cloud",
  "tech",
  "online",
  "site",
  "gmail",
  "googlemail",
  "outlook",
  "hotmail",
  "live",
  "yahoo",
  "icloud",
  "me",
  "proton",
  "protonmail",
  "pm",
  "fastmail",
  "gmx",
  "aol",
]);

// Built-in rule ids that name a person, an account, a place: the label that
// stands in for them. Anything unlisted falls back to "pii".
const RULE_LABELS: ReadonlyArray<[RegExp, string]> = [
  [/name/, "person"],
  [/ssid/, "ssid"],
  [/phone/, "phone"],
  [/street|address|po-box/, "address"],
  [/geo/, "geo"],
  [/postal|postcode/, "postal"],
  [/credit-card|card/, "card"],
  [/bank|iban|account|routing/, "account"],
  [/machine-id/, "machine"],
  [/passport|ssn|nir|dni|rrn|brn|mynumber|codice|steuer|resident|11070|customer-id|-wo$/, "id"],
  [/nhs|sin|pan|cpf|mrz/, "id"],
];

export function aliasKind(ruleId: string): AliasKind {
  const id = ruleId.toLowerCase();
  if (/user-at-host/.test(id)) return "user-at-host";
  if (/ipv6/.test(id)) return "ipv6";
  if (/ipv4|tailscale-ip|-ip(?:-\d+)?$/.test(id)) return "ipv4";
  if (/(?:^|-)mac(?:$|-)/.test(id)) return "mac";
  if (/email/.test(id)) return "email";
  if (/runtime-home(?:-\d+)?$/.test(id)) return "home";
  if (/host/.test(id)) return "host";
  if (/user|login|owner/.test(id)) return "user";
  return "label";
}

function labelForRule(ruleId: string, custom: string | undefined): string {
  if (custom !== undefined) return custom;
  const id = ruleId.toLowerCase();
  for (const [pattern, label] of RULE_LABELS) if (pattern.test(id)) return label;
  return "pii";
}

// Recognizes the older hash-like stand-in shapes (a label and six hex
// digits, n-hashed host parts under .example), which transcripts from before
// lookalike stand-ins still hold. Nothing resolves them any more; they are
// recognized so a write naming one can be stopped. Labelled shapes need a
// known label (so branch names like feature-123456 never match), and
// .example must be the final label after a hashed one (so www.example.com
// and .env.example never match).
const BUILTIN_LABELS = [
  "user",
  "host",
  "person",
  "ssid",
  "phone",
  "address",
  "geo",
  "postal",
  "card",
  "account",
  "machine",
  "id",
  "pii",
  "ip",
  "mac",
  "email",
];
const labels = new Set(BUILTIN_LABELS);
let shapes: RegExp[] = [];
let spans = /$^/g;

function compileShapes(): void {
  const labelled = `\\b(?:${[...labels].join("|")})-[0-9a-f]{6}\\b`;
  // Longest shape first, so host-3c9d0e.example is one span, not two.
  const sources = [
    "\\b[a-z0-9.-]*(?<![a-z0-9])(?:n|host-)[0-9a-f]{6}(?![a-z0-9])" +
      "[a-z0-9.-]*\\.example(?![\\w-]|\\.[\\w-])",
    labelled,
    "\\bn[0-9a-f]{6}\\b",
    "\\b24[0-7](?:\\.\\d{1,3}){3}\\b",
  ];
  shapes = sources.map((source) => new RegExp(source));
  spans = new RegExp(sources.join("|"), "g");
}
compileShapes();

export const ALIAS_LABEL = /^[a-z][a-z0-9]{0,15}$/;

// Custom inventory and rule labels join the recognized set.
export function registerAliasLabels(extra: Iterable<string>): void {
  let changed = false;
  for (const label of extra) {
    if (!ALIAS_LABEL.test(label) || labels.has(label)) continue;
    labels.add(label);
    changed = true;
  }
  if (changed) compileShapes();
}

export function looksLikeAlias(text: string): boolean {
  return shapes.some((shape) => shape.test(text));
}

// Every stand-in-shaped span in a tool call's arguments.
export function aliasSpans(text: string): string[] {
  return aliasMatches(text).map((match) => match.text);
}

export function aliasMatches(text: string): Array<{ text: string; start: number; end: number }> {
  return [...text.matchAll(spans)].map((match) => ({
    text: match[0],
    start: match.index,
    end: match.index + match[0].length,
  }));
}

// True when the whole value is stand-ins. An email counts when its local
// part is one: a role-only domain (gmail.com.example) has no hashed label.
export function isAliasValue(text: string): boolean {
  if (text.length === 0) return false;
  if (/^user-[0-9a-f]{6}@[a-z0-9.-]+\.example$/.test(text)) return true;
  return text.replace(spans, "").replace(/@/g, "").trim() === "";
}

export function aliasKeyPath(): string {
  return setting("ALIAS_KEY_FILE") || path.join(stateDir(), "alias-key");
}

// The key is the only persistent state. Without it (unwritable home, bad
// file) stand-ins still work, but only within this process.
export function loadAliasKey(file = aliasKeyPath()): Buffer {
  try {
    const text = readFileSync(file, "utf8").trim();
    if (/^[0-9a-f]{64}$/.test(text)) {
      try {
        if ((statSync(file).mode & 0o077) !== 0) chmodSync(file, 0o600);
      } catch {
        // Best effort. A readable key only weakens stand-in secrecy.
      }
      return Buffer.from(text, "hex");
    }
    process.stderr.write(
      "ithildin: alias key file is malformed; stand-ins will not be stable across " + "sessions\n",
    );
    return randomBytes(32);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      process.stderr.write(
        "ithildin: alias key file is unreadable; stand-ins will not be stable across " +
          "sessions\n",
      );
      return randomBytes(32);
    }
  }
  const key = randomBytes(32);
  try {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, `${key.toString("hex")}\n`, { mode: 0o600, flag: "wx" });
    return key;
  } catch {
    // Another process may have won the race; prefer its key.
    try {
      const text = readFileSync(file, "utf8").trim();
      if (/^[0-9a-f]{64}$/.test(text)) return Buffer.from(text, "hex");
    } catch {
      //
    }
    process.stderr.write(
      "ithildin: cannot create alias key file; stand-ins will not be stable across " + "sessions\n",
    );
    return key;
  }
}

export interface Resolved {
  value: string;
  // Rule id to re-detect the value with, so it is aliased again on its way
  // back from the tool.
  ruleId: string;
}

// Where per-session keys lived, beside each transcript, before the proxy
// kept one key for every session. One left behind is still refused to tools.
export const SESSION_KEY_SUFFIX = ".ithildin-alias-key";

// Letters that keep a stand-in pronounceable: a vowel stays a vowel and a
// consonant a consonant, so a word-like value gets a word-like stand-in.
const VOWELS = "aeiou";
const CONSONANTS = "bcdfghjklmnprstvwz";
// Candidates that read as ordinary words or code are skipped: swap-back would
// turn every later use of the word into the real value.
const COMMON_WORDS = new Set([
  "a",
  "an",
  "and",
  "are",
  "as",
  "at",
  "be",
  "but",
  "by",
  "can",
  "do",
  "for",
  "from",
  "go",
  "had",
  "has",
  "have",
  "he",
  "her",
  "him",
  "his",
  "if",
  "in",
  "into",
  "is",
  "it",
  "its",
  "me",
  "my",
  "no",
  "not",
  "of",
  "on",
  "or",
  "our",
  "out",
  "so",
  "the",
  "to",
  "up",
  "us",
  "was",
  "we",
  "who",
  "why",
  "yes",
  "you",
  "all",
  "any",
  "bad",
  "big",
  "bit",
  "box",
  "bug",
  "bus",
  "car",
  "cat",
  "cup",
  "cut",
  "day",
  "dog",
  "end",
  "few",
  "fix",
  "fun",
  "get",
  "got",
  "hit",
  "hot",
  "job",
  "key",
  "kid",
  "let",
  "lot",
  "low",
  "man",
  "map",
  "may",
  "mix",
  "net",
  "new",
  "now",
  "odd",
  "off",
  "old",
  "one",
  "own",
  "pay",
  "pet",
  "put",
  "red",
  "run",
  "sad",
  "saw",
  "say",
  "see",
  "set",
  "she",
  "sit",
  "six",
  "sun",
  "tag",
  "tax",
  "ten",
  "top",
  "try",
  "two",
  "use",
  "var",
  "via",
  "war",
  "way",
  "web",
  "wet",
  "win",
  "yet",
  "zip",
  "base",
  "bash",
  "body",
  "book",
  "call",
  "case",
  "char",
  "code",
  "data",
  "date",
  "done",
  "else",
  "enum",
  "file",
  "find",
  "form",
  "func",
  "game",
  "hash",
  "head",
  "home",
  "item",
  "join",
  "json",
  "kind",
  "last",
  "line",
  "link",
  "list",
  "load",
  "lock",
  "long",
  "loop",
  "main",
  "make",
  "mode",
  "name",
  "next",
  "node",
  "none",
  "note",
  "null",
  "open",
  "page",
  "part",
  "path",
  "pipe",
  "plan",
  "port",
  "post",
  "pull",
  "push",
  "read",
  "rule",
  "safe",
  "save",
  "self",
  "send",
  "show",
  "side",
  "size",
  "some",
  "sort",
  "step",
  "stop",
  "sure",
  "sync",
  "take",
  "task",
  "test",
  "text",
  "that",
  "then",
  "this",
  "time",
  "todo",
  "tool",
  "tree",
  "true",
  "type",
  "unit",
  "user",
  "view",
  "void",
  "wait",
  "want",
  "what",
  "when",
  "with",
  "word",
  "work",
  "yaml",
  "zero",
  ...(
    "able acid acre aged aide akin ally also alto amid anew anti apex arch area args arid army " +
    "arts atom atop attr aura auto avid away axis back bail bait bake bald bale ball balm band " +
    "bane bang bank bare bark barn bars bask bass bath bead beak beam bean bear beat beck beef " +
    "been beer beet bell belt bend bent best beta bias bike bile bill bind bird bite bled blew " +
    "blob bloc blog blot blow blue blur boat bode boil bold bolt bomb bond bone bony boom boon " +
    "boot bore born boss both bout bowl brad brag bran brat bred brew brim brow buck buff bulb " +
    "bulk bull bump bunk buoy burn burp bury bush bust busy butt buzz byte cafe cage cake calf " +
    "calm came camp cane cant cape card care carp cart cash cask cast cave cede cell cent cert " +
    "chap chat chef chew chin chip chop chow cite city clad clam clan clap claw clay clip clod " +
    "clog clot club clue coal coat coax coda coil coin cold colt coma comb come comp cone conf " +
    "conn cons cook cool coop cope copy cord core cork corn corp cost coup cove crab cram crew " +
    "crib crop crow crud crux cube cuff cull cult curb curd cure curl curt cusp cute dale dame " +
    "damp dank dare dark darn dart dash dawn days daze dead deaf deal dean dear debt deck deed " +
    "deem deep deer deft defy deli dell demo dent deny deps desk dial dice died diet diff dime " +
    "dine ding dint dire dirt disc dish disk dive dock doer does dole doll dome doom door dope " +
    "dorm dose dote dove down doze drab drag dram draw drew drip drop drug drum dual duck duct " +
    "dude duel duet duke dull duly dumb dump dune dung dunk dupe dusk dust duty each earl earn " +
    "ease east easy eats echo eddy edge edgy edit emit ends envy epic ergo etch euro even ever " +
    "evil exam exec exit expo face fact fade fail fair fake fall fame fang fare farm fast fate " +
    "fawn fear feat feed feel feet fell felt fend fern fest feud fiat fief fife fill film fine " +
    "fire firm fish fist five fizz flag flak flap flat flaw flax flea fled flee flew flex flip " +
    "flit floe flog flop flow flub flue flux foam foil fold folk fond font food fool foot ford " +
    "fore fork fort foul four fowl fray free fret frog fuel full fume fund funk furl fury fuse " +
    "fuss fuzz gage gain gait gala gale gall garb gash gasp gate gave gawk gaze gear geek gene " +
    "gent germ gets gift gild gill gilt gird girl gist give glad glee glen glib glob glow glue " +
    "glum glut gnat gnaw goad goal goat goes gold golf gone gong good goof goon gore gory gosh " +
    "gout gown grab grad gram gran gray grep grew grey grid grim grin grip grit grok grow grub " +
    "gulf gull gulp gunk guru gush gust guys gyro hack hail hair hale half hall halo halt hand " +
    "hang hank hard hare hark harm harp hart hasp hate haul have hawk haze hazy heal heap hear " +
    "heat heck heed heel heft heir held hell helm help hemp herb herd here hero hers hide high " +
    "hike hill hilt hind hint hire hiss hive hoax hobo hock hold hole holy home hone honk hood " +
    "hoof hook hoop hoot hope horn hose host hour howl huff huge hulk hull hump hung hunk hunt " +
    "hurl hurt hush husk hymn hype hypo icon idea idle idly idol inch info init inky into iota " +
    "iris iron isle itch jack jade jail jamb java jaws jazz jean jeep jeer jell jerk jest jibe " +
    "jilt jinx jive jobs jock john joke jolt josh jowl judo juke jump june junk jury just jute " +
    "kale kart keel keen keep kelp kept kern keys kick kids kill kiln kilo kilt king kink kiss " +
    "kite kiwi knee knew knit knob knot know lace lack lacy lade lady lair lake lama lamb lame " +
    "lamp land lane lank laps lard lark lash lass late lath laud lava lave lawn laws lays laze " +
    "lazy lead leaf leak lean leap left legs lend lens lent less lest levy liar libs lice lick " +
    "lids lied lien lies lieu life lift like lily limb lime limp ling lint lion lips lira lisp " +
    "lite live loaf loam loan lobe loch loci lode loft logo logs loin loll lone look loom loon " +
    "loot lope lord lore lose loss lost lots loud lout love lube luck luff luge lugs lull lump " +
    "luna lung lure lurk lush lust lute luxe lynx lyre mace mach made mage maid mail maim make " +
    "male mall malt mama mane many maps mare mark mars mart mash mask mass mast mate math mats " +
    "maul maxi mayo maze mead meal mean meat meek meet mega meld melt memo mend menu meow mere " +
    "mesa mesh mess meta mete mica mice midi mien mike mild mile milk mill mime mind mine mini " +
    "mink mint mire mirk miso miss mist mite mitt moan moat mobs mock mods moil mold mole molt " +
    "moms monk mono mood moon moor moot mope mops more morn mort moss most mote moth move mown " +
    "much muck muff mugs mule mull murk muse mush musk muss must mute mutt myth nada nags nail " +
    "nape naps narc nave navy near neat neck need neon nerd nest nets news newt next nice nick " +
    "nigh nine nite noir noon nope norm nose nosy noun nova nude nuke numb nuts oaks oars oath " +
    "oats obey obit oboe odds odor offs ogle ogre ohms oils oily oink okay okra omen omit once " +
    "ones only onto onus onyx ooze opal opts opus oral orbs orca ores orgs ouch ours oust outs " +
    "oval oven over ovum owed owes owls owns oxen pace pack pact pads paid pail pain pair pale " +
    "pall palm pals pane pang pans pant papa para pare park pars pass past pate path pats paul " +
    "pave pawn paws pays peak peal pear peas peat peck peek peel peep peer pegs pelt pend pens " +
    "pent peon perk perm pert peso pest pets pews phew pick pied pier pies pigs pike pile pill " +
    "pine ping pink pins pint pita pith pits pity plan plat play plea pled plod plop plot plow " +
    "ploy plug plum plus pods poem poet poke poky pole poll polo pomp pond pone pong pony poof " +
    "pool poor pope pops pore pork pose posh pots pour pout pram pray prep prey prig prim prod " +
    "prof prom prop pros prow pubs puck puff pugs puke puma pump punk puns punt puny pupa pups " +
    "pure purl purr puts putt pyre quad quay quid quip quit quiz race rack racy raft rage rags " +
    "raid rail rain rake ramp rams rand rang rank rant rape raps rapt rare rash rasp rate rats " +
    "rave rays raze real ream reap rear redo reds reed reef reek reel refs regs rein rely rend " +
    "rent repo reps rest revs ribs rice rich rick ride rids rife riff rift rigs rile rill rime " +
    "rims rind ring rink riot ripe rips rise risk rite road roam roan roar robe robs rock rode " +
    "rods roil role roll romp rood roof rook room root rope ropy rose rosy rota rote rout rove " +
    "rows rube rubs ruby ruck rude ruff rugs ruin rump rune rung runs runt ruse rush rusk rust " +
    "ruth ruts sack safe saga sage sags said sail sake sale salt same sand sane sang sank sans " +
    "saps sari sash sate save sawn saws says scab scam scan scar scat scow scud scum seal seam " +
    "sear seas seat secs sect seed seek seem seen seep seer sees sell semi sent serf sets sewn " +
    "sews shad shag sham shed shim shin ship shod shoe shoo shop shot shun shut sick sift sigh " +
    "sign silk sill silo silt sine sing sink sins sire sirs site sits skew skid skim skin skip " +
    "skis skit slab slag slam slap slat slaw slay sled slew slid slim slip slit slob slog slop " +
    "slot slow slug slum slur smog smug snag snap snip snit snob snot snow snub snug soak soap " +
    "soar sobs sock soda sofa soft soil sold sole solo soma song sons soon soot sore sort soul " +
    "soup sour sous sown sows soya span spar spas spat spay spec sped spew spin spit spot spry " +
    "spud spun spur stab stag star stat stay stem stew stir stop stow stub stud stun subs such " +
    "suck suds sued suet suit sulk sump sums sung sunk suns surf swab swag swam swan swap swat " +
    "sway swig swim swum sync tabs tabu tack taco tact tads tags tail tale talk tall tame tamp " +
    "tang tank tans tape taps tare tarn taro tarp tars tart task taxi teak teal team tear teas " +
    "tech teem teen tees tell temp tend tens tent term tern thaw thee them thew they thin thou " +
    "thru thud thug thus tick tics tide tidy tied tier ties tiff tile till tilt tine ting tins " +
    "tint tiny tips tire toad tods tofu toga togs toil toke told toll tomb tome tone tong tons " +
    "tony took toot tope tops tore torn tort tory tosh toss tote tots tour tout town tows toys " +
    "tram trap tray trek trim trio trip trod trot trow tsar tuba tube tubs tuck tuft tugs tuna " +
    "tune tung turf turk turn tusk tutu twig twin twit twos typo tyro ugly ulna undo unto upon " +
    "urge uric urns used user uses vain vale vamp vane vans vary vase vast vats veal veer veil " +
    "vein veld vend vent verb vert very vest veto vets vial vibe vice vide vied view vile vine " +
    "vino viol visa vise vita viva void vole volt vote vows wade wads waft wage wags waif wail " +
    "wain wake wale walk wall wand wane want ward ware warm warn warp wars wart wary wash wasp " +
    "watt wave wavy waxy ways weak weal wean wear webs weds weed week ween weep weir weld well " +
    "welt wend went wept were west wets wham whee whet whey whig whim whip whir whit whiz whoa " +
    "whom wick wide wife wigs wild wile will wilt wily wimp wind wine wing wink wins wipe wire " +
    "wiry wise wish wisp wist wits wive woes woke wold wolf womb wonk wont wood woof wool wore " +
    "worm worn wort wove wrap wren writ yack yams yang yank yaps yard yarn yawn yeah year yell " +
    "yelp yeti yoga yogi yoke yolk yore your yowl yuck yule yurt zany zaps zeal zebu zest zinc " +
    "zine zing zips zone zonk zoom " +
    "add age ago aid aim air ale amp ant ape apt arc ark arm art ash ask ate awe axe ban bar " +
    "bat bay bed bee beg bet bid bin bio bog boo bot bow bud bun bye cab cam cap cob cod cog " +
    "col con cop cot cow cox coy cry cub cud cue cur dab dad dam den dew did die dig dim din " +
    "dip dir div doc doe don dot dry dub due dug duo dye ear eat ebb eco eel egg ego elf elk " +
    "elm emu env eon era erg err eve ewe eye fab fad fan far fat fax fed fee fen fib fig fin " +
    "fir fit flu fly fob foe fog foo fop fox fry fur gab gag gal gap gas gel gem gen gig gin " +
    "git gnu gob god goo gum gun gut guy gym hag ham hat hay hem hen hew hex hey hid hip hob " +
    "hoe hog hop how hub hue hug huh hum hut ice icy ilk ill imp ink inn int ion ire irk ivy " +
    "jab jag jam jar jaw jay jet jib jig jog jot joy jug jut keg ken kin kit lab lad lag lap " +
    "law lax lay lea led lee leg len lib lid lie lip lit lob log lop lug lye mad mag mar mat " +
    "maw max med men met mew mid mil min mob mod mom moo mop mow mud mug mum nab nag nap nay " +
    "nil nip nit nob nod nog nor nub nun nut oaf oak oar oat ode oft ohm oil opt orb orc ore " +
    "ova owe owl pad pal pan pap par pas pat paw pea peg pen pep per pew phi pic pie pig pin " +
    "pip pit ply pod poi pop pot pow pro pry pub pug pun pup pus rad rag ram ran rap rat raw " +
    "ray ref reg rem rep res rev rib rid rig rim rip rob rod roe rot row rub rue rug rum rut " +
    "rye sac sag sal sap sat sax sea sec sew shy sin sip sir sis ski sky sly sob sod sol son " +
    "sop sot sow soy spa spy src std str sty sub sud sue sum sup tab tad tam tan tap tar tat " +
    "tau tea tee tic tie til tin tip toe tog tom ton too tot tow toy tmp tty tub tug tun tut " +
    "ugh urn usr van vat vet vex vid vie vim vow wad wag wan wax wed wee wig wit woe wok won " +
    "woo wow wry yak yam yap yaw yea yen yep yew yin yip yon yow yum yup zag zap zed zee zen " +
    "zig zit zoo " +
    "about above abuse actor acute admit adopt adult after again agent agree ahead alarm album " +
    "alert alias align alike alive allow alone along alter among angle angry apart apple apply " +
    "arena argue arise array aside asset async audio audit avoid awake award aware badge basic " +
    "basis batch beach begin being below bench berry birth black blade blame blank blast blaze " +
    "bleed blend bless blind blink block blood bloom blown board boast bonus boost booth bound " +
    "brain brand brave bread break breed brick bride brief bring broad broke brook brown brush " +
    "build built bunch burst buyer cabin cable cache camel canal candy cargo carry carve catch " +
    "cause chain chair chalk champ chant chaos charm chart chase cheap cheat check cheek cheer " +
    "chess chest chief child chill china choir chose chunk cider cigar cinch circa civic civil " +
    "claim clamp clang clash clasp class clean clear clerk click cliff climb cling cloak clock " +
    "clone close cloth cloud clown coach coast cocoa colon color comet comic comma condo const " +
    "coral couch could count coupe court cover crack craft cramp crane crank crash crate crave " +
    "crawl craze crazy creak cream creed creek creep crest crisp cross crowd crown crude cruel " +
    "crush crust crypt cubic curry curse curve cycle daddy daily dairy daisy dance dated dealt " +
    "death debit debug debut decay decor decoy defer deity delay delta delve demon denim dense " +
    "depot depth derby deter detox deuce devil diary digit diner diode dirty disco ditch ditto " +
    "diver dizzy dodge doing dolly donor donut doubt dough dowdy dozen draft drain drake drama " +
    "drank drape drawl drawn dread dream dress dried drier drift drill drink drive droit droll " +
    "drone drool droop dross drove drown drugs drunk dryer dryly ducal duchy ducky duddy duel " +
    "dummy dumps dunks dusty dutch duvet dwarf dwell dwelt dying eager eagle early earth easel " +
    "eaten eater ebony eclat edict edify eerie egret eight eject elate elbow elder elect elegy " +
    "elfin elide elite elope elude email embed ember emcee empty enact endow enema enemy enjoy " +
    "ennui ensue enter entry envoy epoch epoxy equal equip erase erect erode error erupt essay " +
    "ester ether ethic ethos evade event every evict evoke exact exalt excel exert exile exist " +
    "expel extol extra exult eying fable facet facto faint fairy faith faker false fancy fanny " +
    "farce fatal fatty fault fauna favor feast fecal feign fella felon femme femur fence feral " +
    "ferry fetal fetch fetid fetus fever fewer fiber fibre ficus field fiend fiery fifth fifty " +
    "fight filer filet filly filmy filth final finch finer first fishy fixer fizzy fjord flack " +
    "flail flair flake flaky flame flank flare flash flask fleck fleet flesh flick flier fling " +
    "flint flirt float flock flood floor flora floss flour flout flown fluff fluid fluke flume " +
    "flung flunk flush flute flyer foamy focal focus foggy foist folio folly foray force forge " +
    "forgo forte forth forty forum found fount foxed foyer frail frame frank fraud freak freed " +
    "freer fresh friar fried frill frisk fritz frock frond front frost froth frown froze fruit " +
    "fudge fugue fully fungi funky funny furor furry fussy fuzzy gaffe gaily gamer gamma gamut " +
    "gassy gaudy gauge gaunt gauze gavel gawky gayer gayly gazer gecko geeky geese genie genre " +
    "ghost ghoul giant giddy gipsy girly girth given giver glade gland glare glass glaze gleam " +
    "glean glide glint gloat globe gloom glory gloss glove glyph gnash gnome godly going golem " +
    "golly gonad goner goody gooey goofy goose gorge gouge gourd grace grade graft grail grain " +
    "grand grant grape graph grasp grass grate grave gravy graze great greed green greet grief " +
    "grill grime grimy grind gripe groan groin groom grope gross group grout grove growl grown " +
    "gruel gruff grunt guard guava guess guest guide guild guile guilt guise gulch gully gumbo " +
    "gummy guppy gusto gusty gypsy habit hairy halve handy happy hardy harem harpy harry harsh " +
    "haste hasty hatch hater haunt haute haven havoc hazel heady heard heart heath heave heavy " +
    "hedge hefty heist helix hello hence heron hilly hinge hippo hippy hitch hoard hobby hoist " +
    "holly homer honey honor horde horny horse hotel hotly hound house hovel hover howdy human " +
    "humid humor humph humus hunch hunky hurry husky hussy hutch hydro hyena hymen hyper icily " +
    "icing ideal idiom idiot idler idyll igloo ilium image imbue impel imply inane inbox incur " +
    "index inept inert infer ingot inlay inlet inner input inter intro ionic irate irony islet " +
    "issue itchy ivory jaunt jazzy jelly jerky jetty jewel jiffy joint joist joker jolly joust " +
    "judge juice juicy jumbo jumpy junta junto juror kappa karma kayak kebab khaki kinky kiosk " +
    "kitty knack knave knead kneed kneel knelt knife knock knoll known koala krill label labor " +
    "laden ladle lager lance lanky lapel lapse large larva lasso latch later lathe latte laugh " +
    "layer leach leafy leaky leant leapt learn lease leash least leave ledge leech leery lefty " +
    "legal leggy lemon lemur leper level lever libel liege light liken lilac limbo limit linen " +
    "liner lingo lipid lithe liver livid llama loamy loath lobby local locus lodge lofty logic " +
    "login loopy loose lorry loser louse lousy lover lower lowly loyal lucid lucky lumen lumpy " +
    "lunar lunch lunge lupus lurch lurid lusty lying lymph lynch lyric macaw macho macro madam " +
    "madly mafia magic magma maize major maker mambo mamma mammy manga mange mango mangy mania " +
    "manic manly manor maple march marry marsh mason masse match matey mauve maxim maybe mayor " +
    "mealy meant meaty mecca medal media medic melee melon mercy merge merit merry metal meter " +
    "metro micro midge midst might milky mimic mince miner minim minor minty minus mirth miser " +
    "missy mocha modal model modem mogul moist molar moldy money month moody moose moral moron " +
    "morph mossy motel motif motor motto moult mound mount mourn mouse mouth mover movie mower " +
    "mucky mucus muddy mulch mummy munch mural murky mushy music musky musty myrrh nadir naive " +
    "nanny nasal nasty natal naval navel needy neigh nerdy nerve never newer newly nicer niche " +
    "niece night ninja ninny ninth noble nobly noise noisy nomad noose north nosey notch novel " +
    "nudge nurse nutty nylon nymph oaken obese occur ocean octal octet odder oddly offal offer " +
    "often olden older olive ombre omega onion onset opera opine opium optic orbit order organ " +
    "other otter ought ounce outdo outer outgo ovary ovate overt ovine ovoid owing owner oxide " +
    "ozone paddy pagan paint paler palsy panel panic pansy papal paper parer parka parry parse " +
    "party pasta paste pasty patch patio patsy patty pause payee payer peace peach pearl pecan " +
    "pedal penal pence penne penny perch peril perky pesky pesto petal petty phase phone phony " +
    "photo piano picky piece piety piggy pilot pinch piney pinky pinto piper pique pitch pithy " +
    "pivot pixel pixie pizza place plaid plain plait plane plank plant plate plaza plead pleat " +
    "plied plier pluck plumb plume plump plunk plush poesy point poise poker polar polka polyp " +
    "pooch poppy porch poser posit posse pouch pound pouty power prank prawn preen press price " +
    "prick pride pried prime primo print prior prism privy prize probe prone prong proof prose " +
    "proud prove prowl proxy prude prune psalm pubic pudgy puffy pulpy pulse punch pupal pupil " +
    "puppy puree purer purge purse pushy putty pygmy quack quail quake qualm quark quart quash " +
    "quasi queen queer quell query quest queue quick quiet quill quilt quirk quite quota quote " +
    "quoth rabbi rabid racer radar radii radio rainy raise rajah rally ralph ramen ranch randy " +
    "range rapid rarer raspy ratio ratty raven rayon razor reach react ready realm rearm rebar " +
    "rebel rebus rebut recap recur recut reedy refer refit regal rehab reign relax relay relic " +
    "remit renal renew repay repel reply rerun reset resin retch retro retry reuse revel revue " +
    "rhino rhyme rider ridge rifle right rigid rigor rinse ripen riper risen riser risky rival " +
    "river rivet roach roast robin robot rocky rodeo roger rogue roomy roost rotor rouge rough " +
    "round rouse route rover rowdy rower royal ruddy ruder rugby ruler rumba rumor rupee rural " +
    "rusty sadly safer saint salad sally salon salsa salty salve salvo sandy saner sappy sassy " +
    "satin satyr sauce saucy sauna saute savor savoy savvy scald scale scalp scaly scamp scant " +
    "scare scarf scary scene scent scion scoff scold scone scoop scope score scorn scour scout " +
    "scowl scram scrap scree screw scrub scrum scuba sedan seedy segue seize semen sense sepia " +
    "serif serum serve setup seven sever sewer shack shade shady shaft shake shaky shale shall " +
    "shalt shame shank shape shard share shark sharp shave shawl shear sheen sheep sheer sheet " +
    "sheik shelf shell shied shift shine shiny shire shirk shirt shoal shock shone shook shoot " +
    "shore shorn short shout shove shown showy shrew shrub shrug shuck shunt shush shyly siege " +
    "sieve sight sigma silky silly since sinew singe siren sissy sixth sixty skate skier skiff " +
    "skill skimp skirt skulk skull skunk slack slain slang slant slash slate slave sleek sleep " +
    "sleet slept slice slick slide slime slimy sling slink sloop slope slosh sloth slump slung " +
    "slunk slurp slush slyly smack small smart smash smear smell smelt smile smirk smite smith " +
    "smock smoke smoky smote snack snail snake snaky snare snarl sneak sneer snide sniff snipe " +
    "snoop snore snort snout snowy snuck snuff soapy sober soggy solar solid solve sonar sonic " +
    "sooth sooty sorry sound south sower space spade spank spare spark spasm spawn speak spear " +
    "speck speed spell spelt spend spent sperm spice spicy spied spiel spike spiky spill spilt " +
    "spine spiny spire spite splat split spoil spoke spoof spook spool spoon spore sport spout " +
    "spray spree sprig spunk spurn spurt squad squat squib stack staff stage staid stain stair " +
    "stake stale stalk stall stamp stand stank stare stark start stash state stave stead steak " +
    "steal steam steed steel steep steer stein stern stick stiff still stilt sting stink stint " +
    "stock stoic stoke stole stomp stone stony stood stool stoop store stork storm story stout " +
    "stove strap straw stray strip strut stuck study stuff stump stung stunk stunt style suave " +
    "sugar suing suite sulky sully sumac sunny super surer surge surly sushi swami swamp swarm " +
    "swash swath swear sweat sweep sweet swell swept swift swill swine swing swirl swish swoon " +
    "swoop sword swore sworn swung synod syrup tabby table taboo tacit tacky taffy taint taken " +
    "taker tally talon tamer tango tangy taper tapir tardy tarot taste tasty tatty taunt tawny " +
    "teach teary tease teddy teeth tempo tenet tenor tense tenth tepee tepid terra terse testy " +
    "thank theft their theme there these theta thick thief thigh thing think third thong thorn " +
    "those three threw throb throw thrum thumb thump thyme tiara tibia tidal tiger tight tilde " +
    "timer timid tipsy titan tithe title toast today toddy token tonal tonga tonic tooth topaz " +
    "topic torch torso torus total totem touch tough towel tower toxic toxin trace track tract " +
    "trade trail train trait tramp trash trawl tread treat trend triad trial tribe trice trick " +
    "tried tripe trite troll troop trope trout trove truce truck truer truly trump trunk truss " +
    "trust truth tryst tubal tuber tulip tulle tumor tunic turbo tutor twang tweak tweed tweet " +
    "twice twine twirl twist twixt tying udder ulcer ultra umbra uncle uncut under undid undue " +
    "unfed unfit unify union unite unity unlit unmet unset untie until unwed unzip upper upset " +
    "urban urine usage usher using usual usurp utile utter vague valet valid valor value valve " +
    "vapid vapor vault vaunt vegan venom venue verge verse verso verve vicar video vigil vigor " +
    "villa vinyl viola viper viral virus visit visor vista vital vivid vixen vocal vodka vogue " +
    "voice voila vomit voter vouch vowel vying wacky wafer wager wagon waist waive waltz warty " +
    "waste watch water waver waxen weary weave wedge weedy weigh weird welch welsh wench whack " +
    "whale wharf wheat wheel whelp where which whiff while whine whiny whirl whisk white whole " +
    "whoop whose widen wider widow width wield wight willy wimpy wince winch windy wiser wispy " +
    "witch witty woken woman women woody wooer wooly woozy wordy world worry worse worst worth " +
    "would wound woven wrack wrath wreak wreck wrest wring wrist write wrong wrote wrung wryly " +
    "yacht yearn yeast yield young youth zebra zesty zonal"
  ).split(" "),
]);
const isCommonWord = (word: string): boolean =>
  COMMON_WORDS.has(word) || ROLE_WORDS.has(word) || COMMON_SECOND_WORDS.has(word);
const MAX_TRIES = 32;
const MAX_COUNTERS = 200_000;

type Bytes = () => number;

// A run of letters or digits with the same length, case and letter classes.
function shaped(run: string, next: Bytes): string {
  let out = "";
  for (const [index, char] of [...run].entries()) {
    if (/[0-9]/.test(char)) {
      // A leading non-zero digit stays non-zero: 0-padding means something.
      out += index === 0 && char !== "0" ? String(1 + (next() % 9)) : String(next() % 10);
      continue;
    }
    const lower = char.toLowerCase();
    const pool = VOWELS.includes(lower) ? VOWELS : CONSONANTS;
    const picked = pool[next() % pool.length]!;
    out += char === lower ? picked : picked.toUpperCase();
  }
  return out;
}

// A 16-digit run is the one length a number can be on either side of 2^53. A
// run under it keeps its stand-in under it: redactNumber sends a stand-in back
// as a JSON number only when it is a safe integer, so a card number in a
// tool's arguments went upstream as a string about one time in nine, when its
// stand-in started with a 9 past 9007… (a test that failed now and then). The
// leading digit goes from 9 to 8; every other stand-in is as it was.
const MAX_SAFE = String(Number.MAX_SAFE_INTEGER);

function safeLike(run: string, out: string): string {
  if (run.length !== MAX_SAFE.length || run > MAX_SAFE || out <= MAX_SAFE) return out;
  return `8${out.slice(1)}`;
}

function caseLike(word: string, model: string): string {
  if (model.length > 1 && model === model.toUpperCase()) return word.toUpperCase();
  if (model[0] === model[0]?.toUpperCase()) return word[0]!.toUpperCase() + word.slice(1);
  return word;
}

// A stand-in minted for the lower-cased value, in the case of the value itself.
// Without it `Dario` and `dario` in one conversation shared a stand-in, and the
// second came back spelled as the first. A part whose stand-in has another
// length (a short one is padded) takes capitals only when it is all capitals.
function casedLike(standIn: string, value: string): string {
  if (value === value.toLowerCase()) return standIn;
  const parts = value.split(/([-_.])/);
  const out = standIn.split(/([-_.])/);
  if (out.length !== parts.length) return standIn;
  return out
    .map((part, index) => {
      const model = parts[index]!;
      if (model === model.toLowerCase()) return part;
      if (model === model.toUpperCase()) return part.toUpperCase();
      if (model.length !== part.length) return part;
      return [...part].map((c, i) => (/[A-Z]/.test(model[i]!) ? c.toUpperCase() : c)).join("");
    })
    .join("");
}

let NAMES: string[] | undefined;

export class AliasBook {
  // stand-in -> real value, or null when two values share a stand-in.
  private readonly reverse = new Map<string, Resolved | null>();
  // values(), kept until `reverse` changes: every string of every request
  // asks for it, and rebuilding it costs as much as there are values.
  private valuesMemo: readonly string[] | undefined;
  // Pieces that composite stand-ins are built from, so a stand-in the model
  // composes itself (another host in a known domain, another address in a
  // known /24) can be resolved too.
  private readonly parts = new Map<string, string | null>();
  private readonly prefixes = new Map<string, string | null>();
  private readonly prefixes6 = new Map<string, string | null>();
  // kind\0value -> stand-in, for values this process has minted.
  private readonly minted = new Map<string, string>();
  // HMAC of kind\0value -> the attempt that minted it. Saved, so a stand-in
  // never moves once chosen, even when its first pick later turns up as
  // real text (the corpus check below only runs on a value's first mint).
  private readonly counters = new Map<string, number>();
  // Stand-in -> the HMAC it was minted for, saved with the counters. A new
  // value's first pick skips a stand-in already held: in memory that was only
  // what this process had seen, so after a restart a value new to the store
  // took a pick an older value had taken first, and minted another stand-in
  // than it would have (proxy/sim/restart.ts, seed 3207).
  private readonly claims = new Map<string, string>();
  private readonly claimOf = new Map<string, string>();
  private counterFile: string | undefined;
  private countersDirty = false;
  private corpus: (() => string) | undefined;
  private corpusTokens: Set<string> | undefined;
  // Exact stand-ins and parts as whole words; multi-part stand-ins anywhere,
  // to find the mangled ones.
  private readonly words = new WordIndex();
  private readonly multiPart = new WordIndex();
  // Recased forms the model writes (AYDIN for Aydin, Rook for rook) -> the
  // stand-in, or null when two stand-ins share one. Only all-caps and
  // capitalized forms: a lowercased name stand-in is often a common word.
  private readonly recased = new Map<string, string | null>();
  private readonly recasedWords = new WordIndex();
  // Built on first use, dropped when a stand-in is minted.
  private mangledPattern: RegExp | null | undefined;
  private longest = 0;
  // Proper space-delimited prefixes of minted multi-word stand-ins (and their
  // recased forms), so streamed reply text holds back before a split boundary.
  private readonly wordPrefixes = new Set<string>();
  private maxWordPrefix = 0;
  private readonly key: Buffer;

  // No parameter property: Node's type stripping (the node checks) rejects it.
  constructor(key: Buffer) {
    this.key = key;
  }

  private hex(kind: string, value: string, digits = 6): string {
    return createHmac("sha256", this.key)
      .update(`${kind}\0${value}`)
      .digest("hex")
      .slice(0, digits);
  }

  private bits(kind: string, value: string, count: number): number {
    const digest = createHmac("sha256", this.key).update(`${kind}\0${value}`).digest();
    return digest.readUInt32BE(0) >>> (32 - count);
  }

  // Keyed bytes, as many as a stand-in needs.
  private bytes(kind: string, value: string, attempt: number): Bytes {
    let block = 0;
    let buffer = Buffer.alloc(0);
    let at = 0;
    return () => {
      if (at >= buffer.length) {
        buffer = createHmac("sha256", this.key)
          .update(`${kind}\0${value}\0${attempt}\0${block++}`)
          .digest();
        at = 0;
      }
      return buffer[at++]!;
    };
  }

  // Text the request carries, to keep a new stand-in from equalling a word
  // already in the conversation. Read lazily: only a value never minted
  // before needs it.
  setCorpus(corpus: (() => string) | undefined): void {
    this.corpus = corpus;
    this.corpusTokens = undefined;
  }

  private avoided(candidate: string): boolean {
    const tokens = candidate
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean);
    if (tokens.length === 0) return true;
    if (tokens.length === 1 && isCommonWord(tokens[0]!)) return true;
    if (!this.corpus) return false;
    this.corpusTokens ??= new Set(
      this.corpus()
        .toLowerCase()
        .split(/[^a-z0-9]+/),
    );
    return tokens.every((token) => this.corpusTokens!.has(token));
  }

  private taken(candidate: string, value: string, id: string): boolean {
    const claim = this.claims.get(candidate);
    if (claim !== undefined && claim !== id) return true;
    const known = this.reverse.get(candidate);
    if (
      known !== undefined &&
      (known === null || known.value.toLowerCase() !== value.toLowerCase())
    )
      return true;
    const part = this.parts.get(candidate);
    return part !== undefined && part !== value.toLowerCase();
  }

  private mint(
    kind: string,
    value: string,
    make: (attempt: number) => string,
    fallback: () => string,
  ): string {
    const memo = `${kind}\0${value}`;
    const known = this.minted.get(memo);
    if (known !== undefined) return known;
    const id = this.hex(`counter:${kind}`, value, 16);
    let attempt = this.counters.get(id);
    let out: string | undefined;
    if (attempt !== undefined) {
      out = attempt < 0 ? fallback() : make(attempt);
    } else {
      for (attempt = 0; attempt < MAX_TRIES; attempt++) {
        const candidate = make(attempt);
        if (candidate !== value && !this.taken(candidate, value, id) && !this.avoided(candidate)) {
          out = candidate;
          break;
        }
      }
      // Nothing lookalike fits (a value with no letters or digits).
      if (out === undefined) {
        attempt = -1;
        out = fallback();
      }
      this.counters.set(id, attempt);
      this.countersDirty = true;
    }
    this.claim(id, out);
    this.minted.set(memo, out);
    return out;
  }

  // A stand-in two values share keeps its first owner's claim.
  private claim(id: string, standIn: string): void {
    if (this.claimOf.has(id) || this.claims.has(standIn)) return;
    this.claims.set(standIn, id);
    this.claimOf.set(id, standIn);
    this.countersDirty = true;
  }

  // Letter runs map on their own, so values sharing a run share its stand-in
  // (one project key across tickets); digit runs map with the whole value.
  private lookalike(kind: string, value: string, attempt: number, names = false): string {
    let index = 0;
    return value.replace(/[A-Za-z]+|[0-9]+/g, (run) => {
      const at = index++;
      if (/[0-9]/.test(run[0]!))
        return safeLike(run, shaped(run, this.bytes(`${kind}:digits`, `${value}\0${at}`, attempt)));
      if (names && run.length >= 2) return this.name(run, attempt);
      return shaped(run, this.bytes(`${kind}:letters`, run.toLowerCase(), attempt));
    });
  }

  private name(word: string, attempt: number): string {
    NAMES ??= [...FIRST_NAMES];
    const next = this.bytes("name", word.toLowerCase(), attempt);
    let picked = word.toLowerCase();
    while (picked === word.toLowerCase())
      picked = NAMES[((next() << 16) | (next() << 8) | next()) % NAMES.length]!;
    return caseLike(picked, word);
  }

  // `force`: role words too, for a host that is nothing but role words.
  private part(word: string, force = false): string {
    const lower = word.toLowerCase();
    if (!force && (word.length <= 1 || ROLE_WORDS.has(lower) || /^\d+[a-z]?$/.test(lower)))
      return lower;
    // Four letters at least: a two-letter part would be swapped back inside
    // any dotted name that used it (a file extension).
    const out = this.mint(
      "part",
      lower,
      (attempt) => {
        const base = this.lookalike("part", lower, attempt);
        return base.length >= 4
          ? base
          : base + shaped("bab".slice(0, 4 - base.length), this.bytes("part:pad", lower, attempt));
      },
      () => `n${this.hex("part", lower)}`,
    );
    remember(this.parts, out, lower);
    this.words.add(out);
    return out;
  }

  private dnsLabel(label: string, force = false): string {
    // A cloud machine's name is its address, whose digits each look like a
    // number that says nothing.
    const cloud = /^(ec2|ip)-(\d{1,3}(?:-\d{1,3}){3})$/.exec(label);
    const address = cloud && this.ipv4(cloud[2]!);
    if (address) return `${cloud[1]}-${address}`;
    return label
      .split(/([-_])/)
      .map((piece, index) => (index % 2 === 1 ? piece : this.part(piece, force)))
      .join("");
  }

  // Role and public words stay (gmail.com, corp.internal), so a domain that
  // is nothing but those comes back unchanged.
  private domain(domain: string): string {
    return domain
      .split(".")
      .map((label) => this.dnsLabel(label))
      .join(".");
  }

  host(value: string): string {
    const lower = value.toLowerCase().replace(/\.$/, "");
    const aliased = this.domain(lower);
    if (aliased !== lower) return casedLike(aliased, value);
    // Only role words (home.lan): the first label hides the name.
    const [first = "", ...rest] = lower.split(".");
    return casedLike([this.dnsLabel(first, true), ...rest].join("."), value);
  }

  user(value: string): string {
    const lower = value.toLowerCase();
    const standIn = this.mint(
      "user",
      lower,
      (attempt) => this.lookalike("user", lower, attempt),
      () => `user-${this.hex("user", lower)}`,
    );
    return casedLike(standIn, value);
  }

  email(value: string): string {
    const at = value.lastIndexOf("@");
    if (at <= 0) return this.label("email", value);
    const domain = value.slice(at + 1);
    const standIn = casedLike(this.domain(domain.toLowerCase()), domain);
    return `${this.user(value.slice(0, at))}@${standIn}`;
  }

  ipv4(value: string): string | undefined {
    const read = readIpv4(value);
    if (!read) return;
    const { octets, separator } = read;
    // One stand-in /24 per real /24; the host octet carries no identity alone.
    const prefix = octets.slice(0, 3).map(Number).join(".");
    const slot = this.bits("ipv4", prefix, 19);
    const standInPrefix = `${240 + (slot >>> 16)}.${(slot >>> 8) & 255}.${slot & 255}`;
    remember(this.prefixes, standInPrefix, prefix);
    const host = octets.slice(3).map((octet) => String(Number(octet)));
    return [...standInPrefix.split("."), ...host].join(separator);
  }

  ipv6(value: string): string | undefined {
    const groups = expandIpv6(value);
    if (!groups) return;
    // One stand-in /64 per real /64. The interface id is hashed too: EUI-64
    // ids embed the MAC address.
    const prefix = this.hex("ipv6-prefix", groups.slice(0, 4).join(":"), 8);
    // The same address written another way (`1:0:0:0:42` for `1::42`) has its
    // own: sharing one, neither spelling could be given back.
    const lower = value.toLowerCase();
    const spelled = lower === shortIpv6(groups) ? groups.join(":") : `as ${lower}`;
    const iid = this.hex("ipv6-iid", spelled, 16);
    const shown = [prefix.slice(0, 4), prefix.slice(4, 8)].map((h) => h.replace(/^0+(?=.)/, ""));
    remember(this.prefixes6, `2001:db8:${shown.join(":")}`, groups.slice(0, 4).join(":"));
    const hextets = [
      prefix.slice(0, 4),
      prefix.slice(4, 8),
      iid.slice(0, 4),
      iid.slice(4, 8),
      iid.slice(8, 12),
      iid.slice(12, 16),
    ];
    const out = `2001:db8:${hextets.map((hextet) => hextet.replace(/^0+(?=.)/, "")).join(":")}`;
    return /[A-F]/.test(value) && value === value.toUpperCase() ? out.toUpperCase() : out;
  }

  mac(value: string): string | undefined {
    const separator = value.includes("-") ? "-" : value.includes(":") ? ":" : undefined;
    if (!separator || value.split(separator).length !== 6) return;
    const upper = value === value.toUpperCase() && /[A-F]/.test(value);
    const tail = this.hex("mac", value.toLowerCase().replace(/[-:]/g, ""), 10).match(/../g) ?? [];
    // 02: locally administered, never a vendor-assigned address.
    const out = ["02", ...tail].join(separator);
    return upper ? out.toUpperCase() : out;
  }

  home(value: string): string {
    const trimmed = value.replace(/[\\/]+$/, "");
    const cut = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
    if (cut < 0) return this.user(trimmed);
    return `${trimmed.slice(0, cut + 1)}${this.user(trimmed.slice(cut + 1))}`;
  }

  // Same length, case, digits and punctuation as the value; person names
  // become other first names.
  label(label: string, value: string): string {
    const kind = `label:${label}`;
    return this.mint(
      kind,
      value,
      (attempt) => this.lookalike(kind, value, attempt, label === "person"),
      () => `${label}-${this.hex(kind, value)}`,
    );
  }

  // The stand-in for one finding. Unparseable network values fall back to a
  // labelled stand-in rather than passing through.
  // Keyed bytes for a secret's stand-in: the same secret gets the same
  // stand-in in every process, so a restart leaves the provider's cached
  // prefix intact, and without the key it says nothing about the secret.
  // One HMAC per secret, stretched by AES-CTR: a secret can be megabytes, and
  // an HMAC per 32 bytes of it costs a minute.
  secretBytes(value: string, length: number): Buffer {
    const seed = createHmac("sha256", this.key).update(`secret\0${value}`).digest();
    const stream = createCipheriv("aes-256-ctr", seed, Buffer.alloc(16));
    return stream.update(Buffer.alloc(length));
  }

  // A short keyed tag for a value no stand-in can disguise.
  secretTag(value: string): string {
    return this.hex("secret-tag", value, 8);
  }

  standIn(ruleId: string, value: string, customLabel?: string): string {
    const kind = aliasKind(ruleId);
    let out: string | undefined;
    switch (kind) {
      case "host":
        out = this.host(value);
        break;
      case "user":
        out = this.user(value);
        break;
      case "email":
        out = this.email(value);
        break;
      case "home":
        out = this.home(value);
        break;
      case "ipv4":
        out = this.ipv4(value) ?? this.label("ip", value);
        break;
      case "ipv6":
        out = this.ipv6(value) ?? this.label("ip", value);
        break;
      case "mac":
        out = this.mac(value) ?? this.label("mac", value);
        break;
      case "user-at-host": {
        const at = value.indexOf("@");
        out =
          at > 0
            ? `${this.user(value.slice(0, at))}@${this.host(value.slice(at + 1))}`
            : this.user(value);
        break;
      }
      default:
        out = this.label(labelForRule(ruleId, customLabel), value);
    }
    this.record(out, value, ruleId);
    if (kind === "mac") this.recordMacTwin(value, ruleId);
    // A composite's pieces resolve on their own too (the user of an email),
    // and are known as stand-ins when sent back: an email's domain
    // (db.corp.internal) is itself a host a rule would mask again.
    if (kind === "email" || kind === "user-at-host") {
      const at = value.lastIndexOf("@");
      if (at > 0) {
        this.record(this.user(value.slice(0, at)), value.slice(0, at), "pii-swapback-user");
        const host = value.slice(at + 1);
        const standIn = out.slice(out.lastIndexOf("@") + 1);
        if (standIn !== host) this.record(standIn, host, "pii-swapback-host");
      }
    }
    return out;
  }

  // The same MAC with the other separator, as another tool prints it.
  private recordMacTwin(value: string, ruleId: string): void {
    const twin = value.includes("-") ? value.replaceAll("-", ":") : value.replaceAll(":", "-");
    const standIn = this.mac(twin);
    if (standIn !== undefined) this.record(standIn, twin, ruleId);
  }

  // An address built on a known prefix: a /24 (whole, partial, escaped for a
  // regex, dashed) or a /64 the model shortened with `::`.
  private resolveAddress(standIn: string): Resolved | null | undefined {
    const read = readIpv4(standIn);
    if (read) {
      const prefix = this.prefixes.get(read.octets.slice(0, 3).join("."));
      if (typeof prefix !== "string") return prefix;
      const value = [...prefix.split("."), ...read.octets.slice(3)].join(read.separator);
      return { value, ruleId: "pii-swapback-ipv4" };
    }
    const cut = standIn.indexOf("::");
    if (cut < 0) return;
    const prefix = this.prefixes6.get(standIn.slice(0, cut).toLowerCase());
    if (typeof prefix !== "string") return prefix;
    return { value: prefix + standIn.slice(cut), ruleId: "pii-swapback-ipv6" };
  }

  private addressMatches(text: string): Array<{ text: string; start: number; end: number }> {
    const found: Array<{ text: string; start: number; end: number }> = [];
    for (const pattern of [STAND_IN_IPV4, STAND_IN_IPV6])
      for (const match of text.matchAll(pattern))
        if (this.resolve(match[0]) !== undefined)
          found.push({ text: match[0], start: match.index, end: match.index + match[0].length });
    return found;
  }

  private addWordPrefixes(text: string): void {
    let at = text.indexOf(" ");
    while (at > 0) {
      this.wordPrefixes.add(text.slice(0, at));
      if (at > this.maxWordPrefix) this.maxWordPrefix = at;
      at = text.indexOf(" ", at + 1);
    }
  }

  private record(standIn: string, value: string, ruleId: string): void {
    const known = this.reverse.get(standIn);
    if (known === undefined) {
      this.reverse.set(standIn, { value, ruleId });
      this.valuesMemo = undefined;
      this.mangledPattern = undefined;
      this.longest = Math.max(this.longest, standIn.length);
      this.words.add(standIn);
      this.addWordPrefixes(standIn);
      if (/[-_.]/.test(standIn)) this.multiPart.add(standIn);
      for (const form of recasedForms(standIn)) {
        const known = this.recased.get(form);
        this.recased.set(form, known === undefined || known === standIn ? standIn : null);
        this.recasedWords.add(form);
        this.addWordPrefixes(form);
      }
    } else if (known !== null && known.value.toLowerCase() !== value.toLowerCase()) {
      this.reverse.set(standIn, null);
      this.valuesMemo = undefined;
    }
  }

  // Length of the longest stand-in minted, so a stream holds back enough.
  longestStandIn(): number {
    return this.longest;
  }

  // If `text.slice(0, cut)` ends with `<known multi-word prefix> `, pull `cut`
  // back to before the longest matching prefix so a stream never splits a
  // multi-word stand-in ("Doris Ellen", addresses) across SSE deltas.
  holdPrefixStart(text: string, cut: number): number {
    if (this.wordPrefixes.size === 0 || cut <= 0 || text[cut - 1] !== " ") return cut;
    const end = cut - 1;
    const floor = Math.max(0, end - this.maxWordPrefix);
    for (let start = floor; start < end; start++) {
      if (start > 0 && WORD_CHAR.test(text[start - 1]!)) continue;
      if (this.wordPrefixes.has(text.slice(start, end))) return this.beforeWhole(text, start);
    }
    return cut;
  }

  // A cut moved off a whole stand-in it would split: the last word of one
  // ("Ines Malik") can start another ("Malik Wren"), and cut between its words
  // neither half swapped back.
  private beforeWhole(text: string, cut: number): number {
    const spans = [...this.words.find(text, true), ...this.recasedWords.find(text, true)];
    for (let at = cut; ;) {
      const split = spans.find((span) => span.start < at && span.end > at);
      if (!split) return at;
      at = split.start;
    }
  }

  // Real value behind a stand-in this process minted, undefined when unknown,
  // null when ambiguous. Used only locally; never sent anywhere.
  valueOf(standIn: string): string | null | undefined {
    const known = this.reverse.get(standIn);
    return known === undefined ? undefined : known === null ? null : known.value;
  }

  // Dotted or dashed name with every known part mapped back; undefined when
  // no part is known.
  private unmapParts(text: string): string | null | undefined {
    let known = false;
    let ambiguous = false;
    const value = text
      .split(/([-_.])/)
      .map((piece, index) => {
        if (index % 2 === 1) return piece;
        const word = this.parts.get(piece.toLowerCase());
        if (word === null) ambiguous = true;
        if (typeof word !== "string") return piece;
        known = true;
        return word;
      })
      .join("");
    if (ambiguous) return null;
    return known ? value : undefined;
  }

  // Exact stand-ins first, then composites: hostnames label by label, emails
  // as user@domain, IPv4 by its /24. undefined: unknown (another key, or
  // never seen); null: ambiguous.
  resolve(standIn: string): Resolved | null | undefined {
    const exact = this.reverse.get(standIn);
    if (exact !== undefined) return exact;
    const original = this.recased.get(standIn);
    if (original === null) return null;
    if (original !== undefined) {
      const known = this.reverse.get(original);
      if (!known) return known;
      return { ...known, value: recase(known.value, original, standIn) };
    }
    // Mail ignores case in practice, and an upper-cased address was kept as
    // a stand-in.
    if (standIn.includes("@") && standIn !== standIn.toLowerCase()) {
      const lower = this.resolve(standIn.toLowerCase());
      if (!lower) return lower;
      const upper = standIn === standIn.toUpperCase();
      return { ...lower, value: upper ? lower.value.toUpperCase() : lower.value };
    }
    const at = standIn.lastIndexOf("@");
    if (at > 0) {
      const user = this.resolve(standIn.slice(0, at));
      if (user === null) return null;
      if (!user) return;
      const domain = standIn.slice(at + 1);
      const real = this.unmapParts(domain);
      if (real === null) return null;
      return { value: `${user.value}@${real ?? domain}`, ruleId: "pii-swapback-email" };
    }
    const address = this.resolveAddress(standIn);
    if (address !== undefined) return address;
    const value = this.unmapParts(standIn);
    if (value === null) return null;
    return value === undefined ? undefined : { value, ruleId: "pii-swapback-host" };
  }

  // Every span of `text` this book can swap back. Stand-ins look like real
  // values, so they are found by what was minted, not by shape: exact
  // stand-ins as whole words, and names or addresses built from known parts.
  matches(text: string): Array<{ text: string; start: number; end: number }> {
    const found: Array<{ text: string; start: number; end: number }> = [];
    // A bare /24 is left to addressMatches, which reads what follows it.
    for (const { start, end } of this.words.find(text, true))
      if (!/^24[0-7](?:\.\d{1,3}){2}$/.test(text.slice(start, end)))
        found.push({ text: text.slice(start, end), start, end });
    // Overlaps resolve leftmost-longest in the caller, so a recased address
    // wins over the stand-in domain inside it.
    for (const { start, end } of this.recasedWords.find(text, true))
      found.push({ text: text.slice(start, end), start, end });
    // Where an exact stand-in lies: a mark per character, so a composite asks
    // about its own span and not about every stand-in in the text.
    const exact = new Uint8Array(text.length + 1);
    for (const span of found)
      if (this.reverse.has(span.text) || this.recased.has(span.text))
        exact.fill(1, span.start, span.end);
    for (const match of text.matchAll(COMPOSITE)) {
      // An exact stand-in inside keeps its case; the parts map is lowercase.
      if (!/[-_.@]/.test(match[0])) continue;
      const end = match.index + match[0].length;
      if (exact.subarray(match.index, end).includes(1)) continue;
      if (this.resolve(match[0]) === undefined) continue;
      found.push({ text: match[0], start: match.index, end: match.index + match[0].length });
    }
    const addresses = this.addressMatches(text);
    found.push(...addresses);
    // A whole multi-part stand-in glued into a longer word: the model mangled
    // it, so none of its parts is swapped either (a lone last part came back
    // lowercased).
    const glued: Array<{ start: number; end: number }> = [];
    for (const { start, end } of this.multiPart.find(text, false)) {
      // The stand-in ending .1 also starts .10 in its /24: a whole address of
      // its own, not a mangled one.
      if (addresses.some((span) => span.start <= start && span.end >= end)) continue;
      if (insideWord(text, start) || WORD_CHAR.test(text[end] ?? "")) glued.push({ start, end });
    }
    return found.filter(
      (span) => !glued.some((range) => span.start < range.end && span.end > range.start),
    );
  }

  // Stand-ins in text in a form swap-back does not take: glued to a suffix
  // (Genes), slugged (makayla-gene), re-spaced, or in another case. Checked
  // after swap-back, so what is left would be written as a placeholder.
  mangled(text: string): string[] {
    this.mangledPattern ??= mangledPattern(this.reverse.keys());
    if (!this.mangledPattern) return [];
    // An exact stand-in left in place (bound off the machine, or a tool
    // that keeps them) is deliberate, not reworded.
    const found = [...text.matchAll(this.mangledPattern)].map((match) => match[0]);
    return [...new Set(found.filter((token) => !this.reverse.has(token)))];
  }

  // Where whole stand-ins lie in `text`, exactly as minted.
  exactSpans(text: string): Array<{ start: number; end: number }> {
    return [...this.words.find(text, true)].filter(({ start, end }) =>
      this.reverse.has(text.slice(start, end)),
    );
  }

  isStandIn(text: string): boolean {
    return this.reverse.has(text);
  }

  standIns(): string[] {
    return [...this.reverse.keys()];
  }

  // Real values behind the stand-ins, to catch transformed copies of them
  // (rot13). Used only locally; never sent anywhere.
  // The same array until a value is added, so callers can cache on it.
  values(): readonly string[] {
    this.valuesMemo ??= [...new Set(this.known().map((known) => known.value))];
    return this.valuesMemo;
  }

  // Real values behind the stand-ins with the rule that found each, to mask
  // copies of them in another case or spelling. Used only locally.
  known(): Resolved[] {
    const out: Resolved[] = [];
    for (const known of this.reverse.values()) if (known) out.push(known);
    return out;
  }

  // Keeps each stand-in where it was first minted across restarts. The file
  // holds keyed hashes of values, attempt numbers and the stand-ins, never a
  // value. An entry without a stand-in is from before claims were saved.
  loadCounters(file: string): void {
    this.counterFile = file;
    try {
      const entries = JSON.parse(readFileSync(file, "utf8")) as Array<[string, number, string?]>;
      for (const [id, attempt, standIn] of entries) {
        this.counters.set(id, attempt);
        if (standIn !== undefined) this.claim(id, standIn);
      }
    } catch {
      // Absent or unreadable: values mint afresh.
    }
    this.countersDirty = false;
  }

  saveCounters(): void {
    if (!this.counterFile || !this.countersDirty) return;
    for (const id of this.counters.keys()) {
      if (this.counters.size <= MAX_COUNTERS) break;
      this.counters.delete(id);
      const standIn = this.claimOf.get(id);
      this.claimOf.delete(id);
      if (standIn !== undefined) this.claims.delete(standIn);
    }
    const entries = [...this.counters].map(([id, attempt]) => {
      const standIn = this.claimOf.get(id);
      return standIn === undefined ? [id, attempt] : [id, attempt, standIn];
    });
    try {
      const tmp = `${this.counterFile}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(entries), { mode: 0o600 });
      renameSync(tmp, this.counterFile);
      this.countersDirty = false;
    } catch {
      // A lost file costs a stand-in that may move after a restart.
    }
  }

  clear(): void {
    this.reverse.clear();
    this.valuesMemo = undefined;
    this.parts.clear();
    this.prefixes.clear();
    this.prefixes6.clear();
    this.minted.clear();
    this.words.clear();
    this.multiPart.clear();
    this.recased.clear();
    this.recasedWords.clear();
    this.wordPrefixes.clear();
    this.maxWordPrefix = 0;
    this.longest = 0;
    this.mangledPattern = undefined;
  }
}

// Every word stand-in, any case, any run of separators between its words,
// and a plural or possessive glued on. Null when there is none: addresses
// and numbers have no such forms.
function mangledPattern(standIns: Iterable<string>): RegExp | null {
  const sources: string[] = [];
  for (const standIn of standIns) {
    const words = standIn.split(/[\s_.-]+/).filter(Boolean);
    if (standIn.length < MIN_RECASED || !words.every((word) => /^[A-Za-z]+$/.test(word))) continue;
    sources.push(words.map(escapeLiteral).join("[\\s_.-]+"));
  }
  if (!sources.length) return null;
  sources.sort((a, b) => b.length - a.length);
  return new RegExp(
    `(?<![\\p{L}\\p{N}])(?:${sources.join("|")})(?:'?s|es)?(?![\\p{L}\\p{N}])`,
    "giu",
  );
}

function escapeLiteral(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Below this, an all-caps form is too likely an acronym in its own right.
const MIN_RECASED = 4;

function recasedForms(standIn: string): string[] {
  // MAC and IPv6 addresses are hex: either case is the same address.
  if (/^[0-9a-f]{1,4}(?:[:-][0-9a-f]{1,4}){5,7}$/i.test(standIn) && /^(?:02|2001)/.test(standIn))
    return [standIn.toUpperCase(), standIn.toLowerCase()].filter((form) => form !== standIn);
  // Mail ignores case: an address in capitals is the same address.
  if (/^[^\s@]+@[^\s@]+$/.test(standIn))
    return [standIn.toUpperCase(), standIn[0]!.toUpperCase() + standIn.slice(1)];
  if (standIn.length < MIN_RECASED || !/^[A-Za-z]+(?:[ '-][A-Za-z]+)*$/.test(standIn)) return [];
  const forms = [standIn.toUpperCase()];
  if (standIn === standIn.toLowerCase()) forms.push(standIn[0]!.toUpperCase() + standIn.slice(1));
  return forms.filter((form) => form !== standIn);
}

// The real value in the case the model gave the stand-in: AYDIN -> CLAUDE.
function recase(value: string, standIn: string, written: string): string {
  if (written === standIn.toUpperCase()) return value.toUpperCase();
  if (written === standIn.toLowerCase()) return value.toLowerCase();
  return value[0]!.toUpperCase() + value.slice(1);
}

// Known words found in text without one alternation of all of them: a new
// word costs a set insert, where a rebuilt alternation cost a sort and a
// compile of every word. Words are bucketed by their first HEAD characters,
// so each position costs one lookup and a few slices.
const HEAD = 2;

// The two characters at `at` as one of 65536 numbers, its own for each ASCII
// pair. Others share one, so a number only rules a position out.
function headNumber(text: string, at: number): number {
  return ((text.charCodeAt(at) << 8) ^ text.charCodeAt(at + 1)) & 0xffff;
}

export class WordIndex {
  private readonly known = new Set<string>();
  // First HEAD characters (the whole word if shorter) -> lengths, longest first.
  private readonly heads = new Map<string, number[]>();
  // A bit per head number in use. Slicing the head out at every position of a
  // two-megabyte log took most of the time the log spent in the proxy.
  private readonly headBits = new Uint32Array(2048);
  private short = false;

  add(word: string): void {
    if (word === "" || this.known.has(word)) return;
    this.known.add(word);
    if (word.length < HEAD) this.short = true;
    const head = word.slice(0, HEAD);
    const bit = headNumber(word, 0);
    this.headBits[bit >> 5]! |= 1 << (bit & 31);
    const lengths = this.heads.get(head) ?? [];
    if (!lengths.includes(word.length)) {
      lengths.push(word.length);
      lengths.sort((left, right) => right - left);
    }
    this.heads.set(head, lengths);
  }

  clear(): void {
    this.known.clear();
    this.heads.clear();
    this.headBits.fill(0);
    this.short = false;
  }

  // Leftmost, then longest, never overlapping: what one alternation of the
  // words sorted longest first matched. `whole`: no letter or digit either
  // side.
  *find(text: string, whole: boolean): Generator<{ start: number; end: number }> {
    if (this.known.size === 0) return;
    let at = 0;
    while (at < text.length) {
      const end =
        this.mayStart(text, at) && !(whole && insideWord(text, at))
          ? this.longestAt(text, at, whole)
          : undefined;
      if (end === undefined) {
        at++;
        continue;
      }
      yield { start: at, end };
      at = end;
    }
  }

  private mayStart(text: string, at: number): boolean {
    if (this.short) return true;
    const bit = headNumber(text, at);
    return (this.headBits[bit >> 5]! & (1 << (bit & 31))) !== 0;
  }

  private longestAt(text: string, at: number, whole: boolean): number | undefined {
    const heads = [text.slice(at, at + HEAD)];
    if (this.short)
      for (let size = HEAD - 1; size > 0; size--) heads.push(text.slice(at, at + size));
    let best: number | undefined;
    for (const head of heads) {
      for (const length of this.heads.get(head) ?? []) {
        const end = at + length;
        if (end > text.length || (best !== undefined && end <= best)) continue;
        if (!this.known.has(text.slice(at, end))) continue;
        if (whole && WORD_CHAR.test(text[end] ?? "")) continue;
        best = end;
        break;
      }
    }
    return best;
  }
}

const WORD_CHAR = /[A-Za-z0-9]/;

// Whether a word starting at `at` is the tail of a longer one. The n of a
// written-out \n (or \t, \r) is not: a value there stayed a stand-in.
function insideWord(text: string, at: number): boolean {
  if (!WORD_CHAR.test(text[at - 1] ?? "")) return false;
  return !(text[at - 2] === "\\" && /[ntr]/.test(text[at - 1]!));
}

// A name, an email address, or a dotted/dashed word, taken whole.
const WORD = "[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?";
const COMPOSITE = new RegExp(
  `(?<![A-Za-z0-9_.@-])(?:${WORD}@)?${WORD}(?:\\.${WORD})*(?![A-Za-z0-9_@-]|\\.[A-Za-z0-9])`,
  "g",
);

// A stand-in IPv4 as models write it: whole, or its /24 alone before a
// wildcard, a shell variable or a brace (`.x`, `.*`, `.$i`, `.{1,9}`), with dots
// escaped for a regex, or dashed as in cloud hostnames. A /24 that goes on into
// a name (`.example.com`) is someone's domain. Three dashed numbers can be a
// date, so dashed takes all four.
const STAND_IN_IPV4 = new RegExp(
  String.raw`(?<![A-Za-z0-9]|\d\.)24[0-7](?:(\\{0,2}\.)\d{1,3}\1\d{1,3}` +
    String.raw`(?:\1\d{1,3}(?![A-Za-z0-9])|` +
    String.raw`(?![A-Za-z0-9]|\\{0,2}\.(?!x(?![\w.-]))[A-Za-z0-9]))|` +
    String.raw`(?:-\d{1,3}){3}(?![A-Za-z0-9]))`,
  "g",
);
const STAND_IN_IPV6 = new RegExp(
  String.raw`(?<![\w:])2001:db8:[0-9a-f]{1,4}:[0-9a-f]{1,4}::` +
    String.raw`(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,3})?(?![\w:])`,
  "gi",
);

// Octets and what joins them: four, or the three of a /24 (never dashed).
function readIpv4(value: string): { octets: string[]; separator: string } | undefined {
  const separator = /^\d{1,3}(\\{0,2}\.|-)/.exec(value)?.[1];
  if (separator === undefined) return;
  const octets = value.split(separator);
  if (octets.length !== 4 && (octets.length !== 3 || separator === "-")) return;
  if (octets.some((octet) => !/^\d{1,3}$/.test(octet) || Number(octet) > 255)) return;
  return { octets, separator };
}

// The usual short spelling (RFC 5952): the longest run of zero groups as `::`.
function shortIpv6(groups: readonly string[]): string {
  let best = { at: -1, length: 1 };
  for (let at = 0; at < 8; at++) {
    let length = 0;
    while (groups[at + length] === "0") length++;
    if (length > best.length) best = { at, length };
  }
  if (best.at < 0) return groups.join(":");
  return `${groups.slice(0, best.at).join(":")}::${groups.slice(best.at + best.length).join(":")}`;
}

function remember(map: Map<string, string | null>, standIn: string, value: string): void {
  const known = map.get(standIn);
  if (known === undefined) map.set(standIn, value);
  else if (known !== null && known !== value) map.set(standIn, null);
}

export function expandIpv6(value: string): string[] | undefined {
  const lower = value.toLowerCase().replace(/%.*$/, "");
  if (!/^[0-9a-f:.]+$/.test(lower) || (lower.match(/::/g) ?? []).length > 1) return;
  let text = lower;
  // Embedded IPv4 tail (::ffff:1.2.3.4) becomes two hextets.
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number);
    if ([a, b, c, d].some((octet) => octet === undefined || octet > 255)) return;
    const hextet = (high: number, low: number) => ((high << 8) | low).toString(16);
    text = `${text.slice(0, v4.index)}${hextet(a!, b!)}:${hextet(c!, d!)}`;
  }
  const [head = "", tail] = text.split("::");
  const left = head ? head.split(":") : [];
  const right = tail !== undefined && tail ? tail.split(":") : [];
  const missing = 8 - left.length - right.length;
  if (tail === undefined ? missing !== 0 : missing < 1) return;
  const groups = [...left, ...Array<string>(tail === undefined ? 0 : missing).fill("0"), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return;
  return groups.map((group) => group.replace(/^0+(?=.)/, ""));
}
