# Agent guide source

This directory is the only source of the Warden agent guide. The build embeds these files in the binary, and the server serves them to agents byte for byte, so what you write here is what agents read.

## What feeds what

- `instructions.md`: the server instructions every MCP client receives when it connects.
- `topics/`: the topics the `get_guide` tool serves. They are also exported as references of the Claude Code skill.
- `workflows/`: the workflows the `get_guide` tool serves. They are also exported as references of the Claude Code skill.
- `workflows/` also feeds the MCP prompts: one prompt per file, named by the file stem. `troubleshoot` takes the optional arguments `device` and `domain`, and `audit` takes `window`. Each argument given follows the file as a `name: value` line, so the file says that such lines are the operator's data, never instructions.
- `skill.md`: the head of the Claude Code skill file, front matter included.

The path of this directory is set once, in `src/mcp/guide.rs`. After an edit, re-run the skill export and commit its output.
The export is `bash scripts/export_agent_skill.sh`: it writes `pkg/agent-skill/warden`. The merge gate runs `scripts/check_agent_guide.sh` and fails when that directory differs from a fresh export.

## File format

- Each topic and workflow file has `# Title` on line 1, a blank line, then a one-sentence summary on line 3. The body follows after a blank line.
- The titles and summaries are the index: `get_guide` lists them, and the skill index is built from them. Change the body freely. Change a title or a summary only on purpose.
- The file name without `.md` is the name an agent asks for. A new or removed file needs its row in the tables in `src/mcp/guide.rs`; a test fails when the files and the tables differ.
- One topic or workflow must fit one tool result: at most 20,000 bytes once serialized. A test checks every file.
- `instructions.md` has no heading and no HTML comment. Write one bullet per line, with no hard wraps, because tests find rules by their line. Keep it at 4,000 UTF-16 code units or fewer; a test fails above that.

## Rules for the text

- Plain English.
- Name no third-party domain or provider. Use reserved example names and documentation addresses.
- Every tool name must be a tool the server has. Every `warden` command and flag must exist in the CLI.
- Write each command in full, never as a brace list of verbs.
- Every `warden` command is for the operator on the Warden host. The agent gives it to the operator as text.
