// Matches that have a rule's shape and are something else by what stands
// around them. Each one was counted over real agent sessions (2026-12-22)
// before it was turned away, and each is kept narrow: a wrong skip sends the
// value upstream.

import { isGenericAccount } from "./generic-names.ts";

export interface Around {
  preceding: string;
  following: string;
}

// systemd's `name@instance.service`. None of these is a top-level domain.
const UNIT_HOST = /^[\w.-]*\.(?:service|timer|socket|slice|scope|mount)(?![\w-]|\.\w)/i;

export function isUnitName(value: string): boolean {
  return UNIT_HOST.test(value.slice(value.indexOf("@") + 1)) && value.includes("@");
}

// The object a value is read from in code: `user = cfg.name`. No person's
// login starts with one of these and a dot.
const REFERENCE = new RegExp(
  String.raw`^(?:self|this|cls|cfg|config|opts|options|args|props|req|request|ctx|context|` +
    String.raw`process|settings|params)\.`,
);

export function isCodeReference(value: string): boolean {
  return REFERENCE.test(value);
}

// Type names that follow a label in annotations (`host: string`,
// `user: str`), which the labeled host/username rules would otherwise take
// for values.
export const TYPE_NAMES = new RegExp(
  String.raw`^(?:string|str|number|int|integer|float|double|bool|boolean|any|unknown|never|` +
    String.raw`void|object|bytes|dict|list|tuple|char|symbol|bigint|undefined|option|` +
    String.raw`optional|vec|array|record|promise|map|set|i8|i16|i32|i64|u8|u16|u32|u64|usize|` +
    String.raw`isize|f32|f64)$`,
  "i",
);

// The ones above nobody would read as a word someone chose, and what else says
// "no value here". Enough alone; the rest need the `;` or `,` of a declaration.
const PLAIN_TYPES = new RegExp(
  String.raw`^(?:string|str|number|int|integer|float|bool|boolean|bytes|(?:var)?char|bigint|` +
    String.raw`object|any|unknown|undefined|none|nil|required|optional|nullable)$`,
  "i",
);
// Types that hold credentials in common libraries.
const KNOWN_TYPES = new RegExp(
  String.raw`^(?:CryptoKey(?:Pair)?|KeyObject|Secret(?:Str|String|Bytes)|SecureString|` +
    String.raw`JwtPayload|(?:Local)?Date(?:Time)?|(?:Array|Byte)?Buffer|` +
    String.raw`(?:Byte|Char|(?:Big)?(?:Ui|I)nt(?:8|16|32|64)(?:Clamped)?)Array)$`,
);
// `AccessToken`, `ApiKey`: capitalised words of which the last names a thing.
const NAMED_TYPE = new RegExp(
  String.raw`^(?:[A-Z][a-z]+)*(?:Key|Token|Str|String|Bytes|Array|Payload|Secret|Credentials?|` +
    String.raw`Schema|Field|Provider|Ref)$`,
);
const WRAPPED_TYPE = new RegExp(
  String.raw`^(?:Optional|Option|Maybe|Nullable|Union|Annotated|List|Vec|Array|Promise|` +
    String.raw`Readonly|Partial|Box|Arc|Rc|Secret|Zeroizing)` +
    String.raw`(?:\[[A-Za-z_][\w.,|[\]]*\]|<[A-Za-z_][\w.,|<>[\]]*>)$`,
);
const SQL_TYPE = /^(?:n?(?:var)?char2?|(?:var)?binary|text)\(\d{1,5}\)$/i;
const ARGUMENT = String.raw`(?:\w+=)?(?:[A-Za-z_][\w.]*|\d{1,4})`;
const ARGUMENTS = String.raw`\((?:${ARGUMENT}(?:,${ARGUMENT})*)?\)`;
// `forms.CharField()`, `z.string().min(8)`, `getpass()`.
const CALL = new RegExp(
  String.raw`^[A-Za-z_]\w*(?:\(\)|(?:\.[A-Za-z_]\w*)+${ARGUMENTS})(?:\.[A-Za-z_]\w*${ARGUMENTS})*$`,
);
// `input.password`: a credential read from an object that code names so.
const MEMBER = new RegExp(
  String.raw`^(?:self|this|input|form|body|data|user|account|creds|credentials|secrets|env|event|` +
    String.raw`payload|row|session|state|cfg|config|opts|options|args|params|props|req|request|` +
    String.raw`ctx|context|settings)\.[A-Za-z_]*(?:password|passwd|pass|pwd|secret|token|key)$`,
  "i",
);

const ANNOTATION_CHARS_MAX = 200;

// What stands unquoted after a label in code: a type (`password: string;`) or an
// expression (`password = input.password`), never the value itself. Masked, the
// type's name was replaced in the whole file, and as a secret it never came
// back, so an edit could write the made-up word into the source.
export function isCodeAnnotation(value: string, following = ""): boolean {
  if (value.length > ANNOTATION_CHARS_MAX) return false;
  const bare = value.replace(/[,?!]+$/, "");
  const declared = /^[ \t]*[;,]/.test(following) || value.endsWith(",");
  if (CALL.test(bare) || MEMBER.test(bare)) return true;
  return (WRAPPED_TYPE.test(bare) ? [bare] : bare.split("|")).every((part) => {
    const type = part.replace(/(?:\[\])+$/, "");
    return (
      PLAIN_TYPES.test(type) ||
      KNOWN_TYPES.test(type) ||
      WRAPPED_TYPE.test(type) ||
      SQL_TYPE.test(type) ||
      (declared && (TYPE_NAMES.test(type) || NAMED_TYPE.test(type)))
    );
  });
}

// `--- PASS: TestParse/empty_input (0.01s)`: go test's report, not a password.
function isGoTestResult(match: string, value: string, following: string): boolean {
  return (
    /\bPASS:[ \t]+\S+$/.test(match) &&
    /^(?:Test|Benchmark|Example|Fuzz)/.test(value) &&
    /^ \(\d+\.\d+s\)/.test(following)
  );
}

// The digits after `0.`: a float prints up to eighteen of them, and one in ten
// of those passes a checksum. After any other digit it could be a list number.
const isFraction = (value: string, preceding: string) =>
  /^\d+$/.test(value) && /(?:^|[^\d.])0\.$/.test(preceding);

// A column of numbers: `10:22.123 45 6789`. Only with spaces between the
// groups, since `1.123-45-6789` can be a numbered list.
const isNumberColumn = (value: string, preceding: string) =>
  /^\d+(?: \d+)+$/.test(value) && /\d\.$/.test(preceding);

export function isMisread(
  ruleId: string,
  value: string,
  match: string,
  { preceding, following }: Around,
): boolean {
  switch (ruleId) {
    case "env-assignment":
      return (
        isGoTestResult(match, value, following) ||
        (!/[:=][ \t]*["']/.test(match) && isCodeAnnotation(value, following))
      );
    case "password-assignment":
      return !/[:=][ \t]*["']/.test(match) && isCodeAnnotation(value, following);
    case "pii-home-user":
      return isGenericAccount(value);
    case "pii-email":
      return isUnitName(value + following);
    case "pii-user-at-host":
      return UNIT_HOST.test(following);
    case "pii-labeled-user":
      // Quoted, it is a string and not a reference.
      return isCodeReference(value) && !/["']/.test(match);
    case "pii-resident-id-cn":
    case "pii-credit-card":
      return isFraction(value, preceding);
    case "pii-ssn":
    case "pii-phone-jp":
      return isNumberColumn(value, preceding);
    default:
      return false;
  }
}
