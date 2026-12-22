// Matches that have a rule's shape and are something else by what stands
// around them. Each one was counted over real agent sessions (2026-12-22)
// before it was turned away, and each is kept narrow: a wrong skip sends the
// value upstream.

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
      return isGoTestResult(match, value, following);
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
