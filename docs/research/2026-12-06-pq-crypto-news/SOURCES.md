# Source list

All sources were opened on 2026-12-06 unless the row says otherwise. A search result is listed as an index, not as the article behind it. Local artifacts are named by path and were read in this run.

## Sources

| id | source | publisher | date | type | URL | read for |
|---|---|---|---|---|---|---|
| S1 | Immediate Actions to Push Toward Post-Quantum, PP-26-4956, Ver 1.0 (PDF; SHA-256 5A77407358A0A585AC3821895E3AEBA12503CC3F55A0EE152F4C0D1EBBCE786A) | NSA | 2026-12 (URL path 2026-12-01) | primary | https://web.archive.org/web/20261204023737id_/https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF | Exact CNSA 2.0 algorithms, EdDSA wording, whether a break is asserted |
| S2 | NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems | NSA | 2026-12-02 | primary | https://web.archive.org/web/20261206060647/https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ | Government framing of the undisclosed discoveries |
| S3 | CNSA Suite | NSA | accessed 2026-12-05 | primary | https://web.archive.org/web/20261205104315/https://www.nsa.gov/Resources/CNSA-Suite/ | CNSA 2.0 scope and phased timeline |
| S4 | Joint Statement from ONCD, NSA and CISA on Recent Advances in Cryptographic and Cybersecurity Capabilities | CISA | 2026-12-02 | primary | https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities | The "no immediate and widespread threat" assessment |
| S5 | FIPS 204, Module-Lattice-Based Digital Signature Standard | NIST | 2024-08-13 | standard | https://csrc.nist.gov/pubs/fips/204/final | ML-DSA as a standard, not a recommendation |
| S6 | FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard | NIST | 2024-08-13 | standard | https://csrc.nist.gov/pubs/fips/203/final | ML-KEM parameter sets |
| S7 | FIPS 205, Stateless Hash-Based Digital Signature Standard | NIST | 2024-08-13 | standard | https://csrc.nist.gov/pubs/fips/205/final | SLH-DSA as a standard |
| S8 | NIST IR 8547, Transition to Post-Quantum Cryptography Standards | NIST | 2026-10-27 | report | https://csrc.nist.gov/pubs/ir/8547/final | Transition report status and timeline |
| S9 | NIST IR 8547 final PDF | NIST | 2026-10 | report | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | EdDSA deprecation row and 2030/2035 dates |
| S10 | OpenSSL 3.5 Series Release Notes | OpenSSL | 2025-04-08 (3.5.0); 2026-12-01 (3.5.10) | primary | https://openssl-library.org/news/openssl-3.5-notes/ | Native ML-DSA support in OpenSSL 3.5 |
| S11 | Node.js 24.18.0 (LTS) release notes | Node.js | 2026-06-23 | primary | https://nodejs.org/en/blog/release/v24.18.0 | ML-DSA commits in the runtime floor |
| S12 | Node.js v24 crypto documentation | Node.js | accessed 2026-12-06 | primary | https://nodejs.org/docs/latest-v24.x/api/crypto.html | `ml-dsa-87` OID and OpenSSL >= 3.5 footnote |
| S13 | Local Node probe: Node 24.18.0, OpenSSL 3.5.7, ML-DSA-87 sign/verify true, 4,627-byte signature | local measurement | 2026-12-06 | measurement | `node -p "process.versions.node + ' ' + process.versions.openssl"` then `node -e "...generateKeyPairSync('ml-dsa-87')..."` | Runtime floor sufficiency |
| S14 | IACR ePrint search: `Ed25519 break` (3 results) | IACR | 2026-12-06 | index | https://eprint.iacr.org/search?q=Ed25519%20break | Public break search |
| S15 | IACR ePrint search: `Ed25519 attack` (6 results) | IACR | 2026-12-06 | index | https://eprint.iacr.org/search?q=Ed25519%20attack | Reduced-security search |
| S16 | New Quantum Circuits for ECDLP: Breaking Prime Elliptic Curve Cryptography (2026/106) | IACR ePrint | last updated 2026-12-06 | paper | https://eprint.iacr.org/2026/106 | Quantum resource estimate, not an actual break |
| S17 | Preimage-type Attacks for Reduced Ascon-Hash: Application to Ed25519 (2025/1259) | IACR ePrint | last updated 2026-01-14 | paper | https://eprint.iacr.org/2025/1259 | Closest Ed25519-specific cryptanalysis result |
| S18 | CFRG mail archive search: `Ed25519 break` (73 messages) | IETF CFRG | 2026-12-06 | index | https://mailarchive.ietf.org/arch/browse/cfrg/?q=Ed25519%20break | List search for a break thread |
| S19 | CFRG mail archive search: `Ed25519 attack` (133 messages) | IETF CFRG | 2026-12-06 | index | https://mailarchive.ietf.org/arch/browse/cfrg/?q=Ed25519%20attack | List search for an attack thread |
| S20 | NIST CSRC search: `Ed25519` | NIST | 2026-12-06 | index, limited | https://csrc.nist.gov/search?q=Ed25519 | Site search; JavaScript-only, no server-rendered result list |
| S21 | OpenAI Daybreak product page | OpenAI | undated, accessed 2026-12-06 | vendor | https://openai.com/daybreak/ | What Daybreak is and whether it claims cryptography |
| S22 | Daybreak: Tools for securing every organization in the world | OpenAI | 2026-06-22 | vendor | https://openai.com/index/daybreak-securing-the-world/ | Daybreak expansion, GPT-5.5-Cyber |
| S23 | OpenAI Launches Daybreak for AI-Powered Vulnerability Detection and Patch Validation | The Hacker News | 2026-05-12 | secondary | https://thehackernews.com/2026/05/openai-launches-daybreak-for-ai-powered.html | Initial Daybreak launch and scope |
| S24 | OpenAI Unveils Daybreak Red Team, Defense Factory Security Tools | SecurityWeek | 2026-11-13 | secondary | https://www.securityweek.com/openai-unveils-daybreak-red-team-defense-factory-security-tools/ | November Daybreak products, no cryptography claim |
| S25 | Google News RSS index: `OpenAI Daybreak` (69 items) | Google News | 2026-12-06 | index | https://news.google.com/rss/search?q=OpenAI%20Daybreak&hl=en-US&gl=US&ceid=US:en | Independent headlines and dates |
| S26 | Daybreak Red: GPT-6 Cyber and Daybreak Blue: GPT-6 Sol and GPT-6 Luna on Amazon Bedrock | AWS | 2026-12-01/02 | vendor | https://aws.amazon.com/about-aws/whats-new/2026/12/openai-daybreak-red-6-cyber-blue-6-sol-luna-on-amazon-bedrock/ | December availability, not the first launch |
| S27 | Joint statement on transition to post-quantum cryptography | OpenAI | 2026-12-02 | vendor | https://openai.com/index/joint-statement-post-quantum-cryptography/ | Industry support for the government guidance |
| S28 | Joint statement from OpenAI and Anthropic on recent advances in cryptography | OpenAI | 2026-12-05 | vendor | https://openai.com/index/joint-statement-recent-advances-cryptography/ | What the labs admit and withhold |
| S29 | Joint statement from Anthropic and OpenAI on recent advances in cryptography | Anthropic | 2026-12-05 | vendor | https://www.anthropic.com/news/joint-statement-cryptography | Same statement from the other lab |
| S30 | Initial assessment of Anthropic's lattice results (Statement 1) | CIRG | 2026-12 | independent | https://cirg.org/statements/1/ | Independent cryptographic assessment of the ML-KEM/ML-DSA result |
| S31 | NSA Urges Immediate Post-Quantum Migration After Undisclosed AI Cryptography Discoveries | The Hacker News | 2026-12-03 | secondary | https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html | Media framing; what the statements do not say |
| S32 | OpenAI and Anthropic Confirm Internet Cryptography Weaknesses Found During AI Model Testing | The Hacker News | 2026-12-05 | secondary | https://thehackernews.com/2026/12/openai-and-anthropic-confirm.html | Confirmation and remaining unknowns |
| S33 | Claude AI Finds Quantum Attack on ML-KEM and ML-DSA Math, but It Is Far From Practical | The Hacker News | 2026-12-01 | secondary | https://thehackernews.com/2026/12/anthropics-ai-discovers-new-attack-on.html | Lattice paper scope and practical impact |
| S34 | Google News RSS index: `Quantum Scare Looks Like Anthropic Marketing` (69 items) | Google News | 2026-12-06 | index | https://news.google.com/rss/search?q=Quantum%20Scare%20Looks%20Like%20Anthropic%20Marketing&hl=en-US&gl=US&ceid=US:en | Saylor and Sacks allegations, headline level |
| S35 | Google News RSS index: `fear mongering post-quantum cryptography` | Google News | 2026-12-06 | index | https://news.google.com/rss/search?q=fear%20mongering%20post-quantum%20cryptography&hl=en-US&gl=US&ceid=US:en | Media framing of the advisory |
| S36 | Google News RSS index: `OpenAI lobbying cryptography 2026` | Google News | 2026-12-06 | index | https://news.google.com/rss/search?q=OpenAI%20lobbying%20cryptography%202026&hl=en-US&gl=US&ceid=US:en | Lobbying reporting, headline level |
| S37 | DECISIONS.md, ADR-046 (line 3315) and ADR-047 (line 3393) | local repo | accepted 2026-12-03; extended 2026-12-06 | local | DECISIONS.md | Design rationale and stated residuals |
| S38 | SECURITY_CLAIMS.md, Claims 8 (line 246), 19 (line 732), 21 (line 876), 39 (line 2220) | local repo | 2026-12 | local | SECURITY_CLAIMS.md | What the repo claims and what it limits |
| S39 | src/signature-suite.ts | local repo | 2026-12-06 | local | src\signature-suite.ts | Suite encoding, verifier floor, runtime probe |
| S40 | src/anchors.ts | local repo | 2026-12-06 | local | src\anchors.ts | Checkpoint and inclusion verification |
| S41 | src/merkle.ts | local repo | 2026-12-06 | local | src\merkle.ts | RFC 6962 construction and proof walk |
| S42 | DEPLOYMENT.md, build and key custody sections (lines 370 to 442) | local repo | 2026-12-06 | local | DEPLOYMENT.md | Key custody, manifest path, 0.3.0 signer |
| S43 | CHANGELOG.md, 0.3.0 section | local repo | 2026-12-06 | local | CHANGELOG.md | Release contents and breaking changes |
| S44 | README.md | local repo | 2026-12-06 | local | README.md | Node floor, claims, package references |
| S45 | package.json | local repo | 2026-12-06 | local | package.json | Version, engines, files, publish hook |
| S46 | docs/RELEASE.md | local repo | 2026-12-06 | local | docs\RELEASE.md | Release checklist drift |
| S47 | Local gate: `npm run typecheck` and `npm test` | local measurement | 2026-12-06 | measurement | `npm run typecheck; npm test` | 983 tests, 961 pass, 0 fail, 22 skipped |
| S48 | Local build-manifest verification: `npm run build:verify` with the Ed25519 and ML-DSA-87 public keys | local measurement | 2026-12-06 | measurement | `npm run build:verify` | Manifest VERIFIED for ed25519+ml-dsa-87 |
| S49 | npm registry view of `@kcpatt27/aisl` | npm | 2026-12-06 | registry | `npm view @kcpatt27/aisl versions --json` | 0.1.1, 0.1.2, 0.2.0; latest 0.2.0 |
| S50 | Local package dry run and content scan: `npm pack --dry-run --json` and an extracted-tarball scan | local measurement | 2026-12-06 | measurement | `npm pack --dry-run --json`; `npm pack --pack-destination <temp>` then `tar -xf` | 161 files, 426,816 bytes; only `artifacts/sbom.json`; no private-key markers or token-shaped strings |
| S51 | NSA advises immediate transition to quantum-safe crypto. What you should know. | Ars Technica | 2026-12-03 | secondary | https://arstechnica.com/security/2026/12/nsa-advises-immediate-transition-to-quantum-safe-crypto-what-you-should-know/ | Independent analysis of the advisory's vagueness |
| S52 | Senate LDA API query for OpenAI filings | U.S. Senate | 2026-12-06 | blocked | https://lda.senate.gov/api/v1/filings/?client_name=OpenAI&filing_year=2026 | Lobbying disclosure; returned 503 maintenance |
| S53 | OpenSecrets organization page for OpenAI | OpenSecrets | 2026-12-06 | blocked | https://www.opensecrets.org/orgs/openai/summary | Lobbying and funding; returned 403 Cloudflare challenge |
| S54 | .github/workflows/verify.yml | local repo | 2026-12-06 | local | .github\workflows\verify.yml | CI matrix is Node 24.18.0 only; no publish job |
| S55 | bin/aisl.mjs | local repo | 2026-12-06 | local | bin\aisl.mjs | Published launcher imports compiled `dist/cli.js` |

## Search log

| date | index | query | result |
|---|---|---|---|
| 2026-12-06 | IACR ePrint | `Ed25519 break` | 3 results. Newest is 2026/106, a quantum ECDLP circuit paper. No classical Ed25519 break. |
| 2026-12-06 | IACR ePrint | `Ed25519 attack` | 6 results. Includes 2025/1259, a reduced-round Ascon-Hash preimage/binding result, and 2021/781. No signature forgery against deployed Ed25519. |
| 2026-12-06 | IACR ePrint | `EdDSA forgery` | No result count was returned; the page showed no matching entries. Treated as a null result, not proof. |
| 2026-12-06 | CFRG mail archive | `Ed25519 break` | 73 messages. First page is hybrid-signature and protocol-review traffic; no break announcement. |
| 2026-12-06 | CFRG mail archive | `Ed25519 attack` | 133 messages. First page includes a 2026-12-03 protocol review and hybrid-KEM traffic; no break announcement. |
| 2026-12-06 | NIST CSRC | `Ed25519` | JavaScript-only search shell; no server-rendered result list. NIST IR 8547 and FIPS 204 were read directly instead. |
| 2026-12-06 | Google News RSS | `OpenAI Daybreak` | 69 items. Independent headlines from CNBC, SecurityWeek, Quartz, GeekWire, Reuters, TechRepublic. |
| 2026-12-06 | Google News RSS | `Quantum Scare Looks Like Anthropic Marketing` | 69 items. Headlines include Saylor's "marketing" claim and Sacks's "regulatory capture" claim. |
| 2026-12-06 | Google News RSS | `fear mongering post-quantum cryptography` | Items include Ars Technica, TechRadar, Futurism and Seeking Alpha. |
| 2026-12-06 | Google News RSS | `OpenAI lobbying cryptography 2026` | Items include LA Times, Crypto Briefing and Digg. Headline level only. |

## Blocked or limited sources

- Direct `nsa.gov` and `media.defense.gov` requests returned HTTP 403 (Akamai) on 2026-12-06. The NSA advisory PDF and press release were read through Wayback Machine snapshots. The PDF hash above is the artifact that was read.
- The NSA PDF's text layer was extracted locally. A full-text search of the extracted 891 lines found no occurrence of `broken`, `compromise`, `attack`, or `vulnerable`. The word `deprecated` appears next to Diffie-Hellman groups, not next to EdDSA.
- `lda.senate.gov` returned HTTP 503 "Site Under Maintenance" on 2026-12-06.
- `opensecrets.org` returned HTTP 403 with a Cloudflare JavaScript challenge on 2026-12-06.
- Google News RSS link resolution returned a JavaScript shell, not the publisher page, for the Saylor and Sacks items. Those rows are headline-level only.
- NIST's CSRC search page is JavaScript-rendered. The owning IR 8547 and FIPS pages were opened directly; the site-wide search itself is not a complete index check.
