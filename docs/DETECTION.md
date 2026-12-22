# Detection rules

A finding means that the code or files contain a pattern worth reviewing. It is not a verdict. Severity says how serious the behaviour would be, and confidence says how clearly the evidence shows it.

| Area | Rule | Looks for |
| --- | --- | --- |
| Accounts | CRED-SESSION | Reads the Minecraft session token |
| | CRED-LAUNCHER | Launcher account files |
| | CRED-BROWSER | Browser credential storage |
| | CRED-DISCORD | Discord local storage |
| | CRED-WALLET | Wallet or messenger data |
| | CRED-DPAPI | Decrypting Windows-protected data |
| Network | NET-WEBHOOK | Discord webhook address |
| | NET-BOT | Telegram bot API |
| | NET-RAWIP | Hard-coded IP address |
| | NET-IPLOOKUP | Public IP lookup |
| | NET-CHAIN | Data looked up through a blockchain gateway |
| | NET-USE | Any network use, informational |
| Programs and files | EXEC-SHELL, EXEC-PROCESS | Command shells and other programs |
| | DROP-EXEC, DROP-FILE | Downloading, then writing or starting |
| | PERSIST | Startup folders, Run keys and scheduled tasks |
| | DEFENCE | Commands that weaken security software |
| | FS-JAR | Searching for and writing JAR files |
| Capture | CLIP-SEND, CLIP-REPLACE | Clipboard near network code or wallet patterns |
| | SCREEN | Screen capture |
| Loading code | LOAD-DYNAMIC, LOAD-REMOTE, LOAD-ENCRYPTED, LOAD-SCRIPT | Classes or scripts loaded while running |
| | NATIVE, AGENT | Native libraries and Java agents |
| Hiding | OBFUSCATION, ENCODED | Heavy obfuscation and readable text hidden in encoded constants |
| | ANTI-ANALYSIS | Names of analysis tools |
| Resources | RES-EXE, RES-NATIVE, RES-DISGUISED, RES-OPAQUE, RES-UNDECLARED | Programs, native libraries, mismatched types, opaque data, undeclared nested archives |
| Archive | ARC-STRUCTURE, ARC-UNREADABLE, MISSING-ENTRY | Irregular structure, unreadable content, missing entrypoints |

Networking, file access and obfuscation are not treated as malicious alone. Where a rule needs several behaviours, they must occur close together in the code.

## What it cannot see

- Behaviour that exists only at run time, such as code downloaded later.
- The contents of native libraries and encrypted data.
- Strings built or decrypted while running.
- Whether the code ever ran, or why it was written.

A determined author can avoid any fixed set of rules. "No elevated findings" means that no rule matched, and nothing more. Comparing with a copy from the publisher's own page is stronger evidence.

Detection accuracy has not been measured against real malware.
