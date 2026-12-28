# What the loop sim runs (checks/sim-coverage.ts): a fixed set of sessions, so
# code no session reaches is seen when it lands.
{
  pkgs,
  root,
}:

pkgs.runCommand "check-sim-coverage" { nativeBuildInputs = [ pkgs.bun ]; } ''
  export HOME="$TMPDIR"
  mkdir repo
  cp -R ${root}/proxy ${root}/engine repo/
  cp ${root}/README.md repo/
  chmod -R u+w repo
  cd repo
  cd proxy
  bun test ./sim/cover.ts --coverage --coverage-reporter=lcov
  bun ${root}/checks/sim-coverage.ts coverage/lcov.info
  touch "$out"
''
