# Argument Injection

Argument injection occurs when an application constructs a process invocation
so attacker-controlled input changes the program's option, subcommand, or
response/config-file interpretation. It is distinct from shell injection: the
process may be started without a shell (for example via list-form `subprocess`
with `shell=False`) and still parse user input as an option, flag, subcommand,
or `@response-file`/config directive. A rejected shell metacharacter or a
generic command error cannot close an argument-injection hypothesis; see
`skills/web-app/playbooks/command-injection.md` for shell-parsing coverage.

## Validation

Use a synthetic fixture and one harmless, observable effect that distinguishes
the intended positional value from an option, subcommand, or response/config-file
interpretation. Capture a benign baseline and paired control. Review the exact
argument vector, option terminator behavior, parser configuration, and the
caller's authorization when source or logs are supplied. Do not use destructive
options, file or shell access, network callbacks, credential values, or
parser-specific bypass strings.

**Synthetic list-form subprocess example:** an export endpoint invokes
`subprocess.run(["tool", "--format", "csv", user_name], shell=False)`.
- **Normal-operand control:** `user_name="report-a"` produces standard CSV output
  for fixture `report-a`.
- **Harmless discriminating probe:** `user_name="--version"` (or another
  harmless, parser-specific read-only flag) returns version output instead of
  treating the string as an operand, proving parser-level option interpretation
  despite `shell=False`.

An error or changed status alone does not establish impact. The proof must show
that the intended program interpreted the input as an unauthorized option,
subcommand, or response/config-file value and caused an in-scope observable
effect. Record the program/parser and version so remediation matches the actual
invocation interface. Prefer fixed executable paths, argument arrays, explicit
allowlists, and parser-supported operand termination — do not present
`shell=False` or `--` as universal fixes, because some programs ignore `--`,
accept subcommands/response files (`@file`), or re-parse config arguments.

## Evidence

Save the exact baseline and control input, synthetic fixture state, effective
argument vector or authorized source trace, response/effect, guard receipt, and
limits under `$ENG_DIR/evidence/exploitation/argument-injection/`.

## Stop Conditions

- Stop on any effect outside the synthetic fixture, filesystem, network, or
  service boundary.
- Stop if the parser or exact invocation cannot be identified, or if the only
  signal is an error or status change.

## Blocked Actions

- Shell spawning, command chaining, file reads/writes, destructive options,
  credential extraction, callbacks, or unbounded option fuzzing.
- Treating shell metacharacters or an error page alone as proof of argument
  injection.
