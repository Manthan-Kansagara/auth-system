# Quality report

| Check | Result |
|---|---|
| Topics of the project found in the Markdown and in the handbook PDF | 18 of 18, see [COVERAGE.md](COVERAGE.md) |
| Example programs | 9 of 9 run without error |
| Outputs printed in the handbook, compared with real runs | 7 of 7 match |
| Code shown in the handbook, compared with the source files | 5 of 5 identical |
| PDF layout | 4 files, 0 faults. A few pages end early because the next diagram starts on a new page |
| Independent comparison of all statements with the code | 18 points found, all corrected |

**Examples of corrections:** API keys and sensitive actions also stop when Redis is down, not only new sign-ins. An administrator cannot replace an invitation *for* an admin or owner; who sent it does not matter. Projects stay when the person who created them deletes their account.

**Remaining doubt:** Real Google and GitHub accounts were not used, so those chapters rest on the demo provider, simulated answers and the standards.
