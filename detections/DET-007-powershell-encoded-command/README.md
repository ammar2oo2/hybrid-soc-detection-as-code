# DET-007: PowerShell started with an encoded command

**Why it matters:** encoding hides what a command does from people and simple filters. ATT&CK T1059.001, Execution.

**Needs:** the audit policy "Process Creation" for success, and "Include command line in process creation events". Without the second, this rule sees nothing.

**Known false positives:** some management tools encode commands to avoid problems with quotes. Decode the text before judging it.

**Misses:** a renamed copy of PowerShell, commands typed into an open window, scripts that decode text themselves, encoded text shorter than 16 characters, and a tab instead of a space before the option.
