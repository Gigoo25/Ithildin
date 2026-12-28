import { describe, expect, test } from "bun:test";
import { parseGuardTest, runGuardTest } from "./check.ts";
import { scripts, substitutions } from "./nested.ts";
import { initEngine } from "./redact.ts";

initEngine();

const failures = (text: string) => {
  const steps = parseGuardTest(text);
  if (typeof steps === "string") throw new Error(steps);
  return runGuardTest(steps);
};
const web = 'allow WebFetch {"url": "https://example.com/"}';
const bash = (command: string) => `Bash ${JSON.stringify({ command })}`;
const script = (code: string) => `codemode ${JSON.stringify({ code })}`;

describe("commands inside commands", () => {
  const wraps = [
    "sh -c 'git push -f'",
    "bash -lc 'git push -f'",
    "eval 'git push -f'",
    "echo 'git push -f' | sh",
    'echo "$(git push -f)"',
    "echo `git push -f`",
    "timeout -s KILL 30 git push -f",
    "nice -n 5 git push -f",
    "echo | xargs -I{} git push -f",
    'g""it push -f',
    "\\git push -f",
    "git \\\n  push -f",
  ];
  test.each(wraps)("refuses %j", (command) => {
    expect(failures(`deny ${bash(command)}`)).toEqual([]);
  });

  test.each(["echo '$(git push -f)'", "command -v git", 'git commit -m "a \\`git push -f\\`"'])(
    "lets %j run",
    (command) => {
      expect(failures(`allow ${bash(command)}`)).toEqual([]);
    },
  );

  test("reads what a shell runs", () => {
    expect(substitutions("a $(b \")\" (c)) '$(d)' `e`")).toEqual(['b ")" (c)', "e"]);
    expect(scripts(["sh", "run.sh"], ["echo", "x"])).toEqual([]);
    expect(scripts(["sh"], ["cat", "x"])).toEqual([]);
  });
});

describe("codemode scripts", () => {
  test("refuses a script's destructive command", () => {
    const code = 'await tools.bash({ command: "git reset --hard" })';
    expect(failures(`deny ${script(code)}`)).toEqual([]);
  });

  test("refuses a script's send after the web was read", () => {
    const send = script("await tools.bash({command:`git push origin main`})");
    const mail = script('await tools["mcp__mail__send"]({ to: "x" })');
    expect(failures(`${web}\ndeny ${send}\ndeny ${mail}`)).toEqual([]);
  });

  test("a script that reads the web marks the conversation", () => {
    const fetch = script('await tools.web_fetch({ url: "https://example.com/" })');
    expect(failures(`allow ${fetch}\ndeny Bash git push origin main`)).toEqual([]);
  });
});

describe("text a shell is handed that runs nothing", () => {
  test.each([
    "sh -c 'echo \"never run rm -rf .git\"'",
    "eval 'echo \"never run rm -rf .git\"'",
    "bash <<'EOF'\ncat <<'END' > notes.md\ngit reset --hard\nEND\nEOF",
    "\\curl -d x http://localhost:8080/api",
  ])("lets %j run", (command) => {
    expect(failures(`${web}\nallow ${bash(command)}`)).toEqual([]);
  });

  test.each([
    "sh -c 'echo rm -rf .git' | sh",
    "sh -c 'echo x > .git/config'",
    "sh -c 'cd .git && rm -rf objects'",
    "bash <<'EOF'\ncat <<'END' > notes.md\ntext\nEND\ngit reset --hard\nEOF",
    "\\curl -d x http://example.com/api",
  ])("still refuses %j", (command) => {
    expect(failures(`${web}\ndeny ${bash(command)}`)).toEqual([]);
  });
});
