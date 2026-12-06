# Findings: post-quantum cryptography news, 2026-12-01 to 2026-12-06

## Bottom line

This is a **mix**: a real compliance and deprecation signal, a real but theoretical post-quantum research result, a large amount of media framing, and one unresolved allegation.

- **Real:** EdDSA is not approved in CNSA 2.0, and NIST IR 8547 lists EdDSA as deprecated after 2030 and disallowed after 2035. Ed25519 is quantum-vulnerable because Shor's algorithm breaks elliptic-curve discrete logarithms. The December 2026 ML-KEM/ML-DSA lattice result is a real research event.
- **Not proven:** a classical break of Ed25519. The NSA advisory does not say Ed25519 is broken, and the IACR ePrint and CFRG searches found no such result as of 2026-12-06.
- **Not a cryptography product:** OpenAI Daybreak is a cybersecurity product line for vulnerability discovery, testing and patching. Its page and the independent reports contain no Ed25519, ML-DSA or post-quantum claim.
- **Unresolved:** which algorithms the OpenAI and Anthropic findings affect, whether anyone paid for the fear framing, and whether the withheld findings include Ed25519. No source opened here answers those questions.

The practical answer for aiSL is: keep ML-DSA-87, do not call the hybrid suite "CNSA 2.0 compliant," state that the post-quantum guarantee is ML-DSA-87 alone, and fix the release documentation and key-distribution path before npm publish.

## Contradictions

1. **"Significant threat" against "no immediate and widespread threat."** The NSA press release says the discoveries present "a significant threat to cryptographic systems protecting sensitive information" (S2). The CISA, ONCD and NSA joint statement issued the same day says the advances "do not present an immediate and widespread threat to that cryptography" (S4). The two statements can both be true if one is long-term significance and the other is immediate prevalence, but a reader who quotes only one gets the wrong emphasis.
2. **"EdDSA is not approved" against "Ed25519 is broken."** The advisory lists EdDSA among algorithms "not approved in CNSA 2.0 or CNSA 1.0" (S1). It contains no occurrence of "broken", "compromise", "attack" or "vulnerable" in the extracted text. Media and reader inference turned non-approval into a break; the document does not support that.
3. **"Weaknesses in some cryptography" against "no effect on NIST PQC."** OpenAI and Anthropic say they found weaknesses in "some of the cryptography that protects the internet" and that the findings "do not affect NIST's post-quantum standards" (S28, S29). The public cannot name the affected algorithms, so the scope is unresolved, not settled by either half of the sentence.
4. **The lattice paper against the AI discoveries.** Anthropic's four papers target module-lattice problems behind ML-KEM and ML-DSA (S33). OpenAI says the AI-discovered weaknesses are "unrelated to Anthropic's recent papers on lattice cryptography" (S28). Treating the lattice paper as the explanation for the advisory is a contradiction the sources do not support.
5. **Daybreak's launch date.** The Hacker News reports Daybreak launched on 2026-05-12 (S23). The December 2026 coverage is about Daybreak Red Team, Defense Factory and AWS Bedrock availability (S24, S26), not the first launch. A "December Daybreak launch" framing is a timeline error.
6. **The repo's release document against the repo's tag.** `docs/RELEASE.md` still says "released 0.1.2", tags through `v0.1.2`, and 857 passing tests (S46). `package.json` is 0.3.0, the tag is `v0.3.0`, and the current gate is 983 tests with 961 passing (S45, S47). This is local documentation drift, not a cryptographic contradiction.
7. **"Break both algorithms" against a quantum adversary.** ADR-046 says a v2 anchor is forged "only by breaking both algorithms or holding both private keys" (S37). That is true against a classical adversary. A cryptographically relevant quantum computer breaks Ed25519 with Shor's algorithm, so against a quantum adversary the post-quantum guarantee is ML-DSA-87 alone (S9, S1). The sentence needs that qualifier.

## Surface coverage

| class | status | evidence or reason |
|---|---|---|
| primary docs | checked | NSA PP-26-4956 PDF (S1), NSA press release (S2), FIPS 204 (S5), NIST IR 8547 (S9), OpenAI Daybreak (S21), OpenAI 2026-12-05 statement (S28); https://csrc.nist.gov/pubs/fips/204/final |
| source tree or file listing | checked | `npm pack --dry-run --json` reports 161 files and only `artifacts/sbom.json` under `artifacts/`; `git ls-tree -r --name-only HEAD` lists the tracked tree (S50) |
| derivatives | checked | Independent coverage and repackages: The Hacker News (S23, S31, S32, S33), SecurityWeek (S24), Ars Technica (S51), Google News index (S25), AWS models (S26); https://news.google.com/rss/search?q=OpenAI%20Daybreak. No model quantization applies to this question. |
| release timeline and freshness | checked | Dates: FIPS 2024-08-13; OpenSSL 3.5.0 2025-04-08; Daybreak 2026-05-12; Node 24.18.0 2026-06-23; IR 8547 2026-10-27; advisory PDF path 2026-12-01; press release 2026-12-02; labs' disclosure 2026-12-05; today 2026-12-06; https://csrc.nist.gov/pubs/ir/8547/final |
| independent measurements | checked | `node` ML-DSA-87 probe (S13); `npm test` 983/961/0/22 (S47); `npm run build:verify` VERIFIED (S48); CIRG assessment (S30); ePrint and CFRG searches (S14 to S19) |
| local constraints | checked | `DECISIONS.md` ADR-046/047 (S37), `SECURITY_CLAIMS.md` Claims 8/19/21/39 (S38), `src/signature-suite.ts` (S39), `src/anchors.ts` (S40), `src/merkle.ts` (S41), `DEPLOYMENT.md` (S42), `package.json` (S45) |
| contradictory evidence | checked | `## Contradictions` above cites S2/S4, S1/S31/S35, S28/S29, S33/S28, S23/S25/S26, S46/S45, and S37/S9 |

### Coverage notes

- The "source tree" row is the repo tree and the npm package file list. For a model question this row would be the model tree; here the artifact is a release.
- The "derivatives" row covers secondary coverage, repackages and partner distribution. There is no fine-tune, quantization or fork in this question.
- The "independent measurements" row includes local commands because the runtime floor and the package gate are measurable. CIRG is the independent cryptographic assessment of the lattice result.
- The "release timeline" row records the newest source date and today's date, so a "no break" claim is tied to 2026-12-06 rather than to an undated search.

## What happened, in order

| date | event | source |
|---|---|---|
| 2024-08-13 | NIST publishes FIPS 203, 204 and 205. | S5, S6, S7 |
| 2025-04-08 | OpenSSL 3.5.0 adds ML-KEM, ML-DSA and SLH-DSA. | S10 |
| 2026-05-12 | OpenAI launches Daybreak as a cybersecurity initiative. | S23 |
| 2026-06-22 | OpenAI expands Daybreak, releases GPT-5.5-Cyber, starts Patch the Planet. | S22 |
| 2026-06-23 | Node 24.18.0 is released. | S11 |
| 2026-10-27 | NIST IR 8547 becomes final. | S8 |
| 2026-11-12/13 | OpenAI announces Daybreak Red Team and Defense Factory. | S24 |
| 2026-11-30/12-01 | Anthropic releases four lattice papers; The Hacker News covers the result on 12-01. | S33 |
| 2026-12-01 | NSA advisory PDF path is dated 2026-12-01; the document is PP-26-4956, December 2026, Ver 1.0. | S1 |
| 2026-12-02 | NSA press release, CISA/ONCD/NSA joint statement, OpenAI and Anthropic PQC statement, AWS Daybreak model availability. | S2, S4, S27, S26 |
| 2026-12-03 | The Hacker News and Ars Technica publish independent analyses. | S31, S51 |
| 2026-12-05 | OpenAI and Anthropic confirm they found the weaknesses and withhold methods and timelines. | S28, S29 |
| 2026-12-06 | This research pass is run. | S14 to S20 |

The date in the question, 2026-12-01, matches the PDF path and the advisory's December 2026 version. The NSA press release is dated 2026-12-02. Both dates are real; they are not the same document.

## Daybreak is a cybersecurity product, not a cryptography launch

The official page says Daybreak is for defenders to "Uncover complex vulnerabilities, test defenses, and develop fixes." It offers a Codex plugin, Daybreak Blue for defensive workflows with fewer refusals, and Daybreak Red for authorized security testing (S21). The Hacker News describes the May 2026 launch as "a new cybersecurity initiative that brings together frontier artificial intelligence (AI) model capabilities and Codex Security" (S23). SecurityWeek describes the November products as "two new Daybreak cybersecurity products that use AI agents to test web applications for vulnerabilities and help security teams develop fixes" (S24).

The official page, the May launch report, the November product report and the June expansion post contain no claim about Ed25519, ML-DSA, post-quantum migration or a cryptographic break. Daybreak is a real commercial product line with a research and partner component, not a research initiative and not a marketing campaign in the sense the question asks. It is also not a post-quantum product.

The December 2026 news around Daybreak is an expansion and a cloud distribution deal: GPT-6 Cyber and Daybreak Blue became available on Amazon Bedrock, with AWS credits and a partnership announcement (S26, S25). The first Daybreak launch was 2026-05-12. A report that calls December the "Daybreak launch" is compressing two different events.

## The NSA advisory: approval, not a break

The advisory is PP-26-4956, "Immediate Actions to Push Toward Post-Quantum," December 2026, Ver 1.0. Its CNSA 2.0 table approves:

| function | algorithm | parameter |
|---|---|---|
| symmetric encryption | AES | 256-bit keys |
| key establishment | ML-KEM (FIPS 203) | ML-KEM-1024 |
| digital signatures | ML-DSA (FIPS 204) | ML-DSA-87 |
| hashing | SHA-384 or SHA-512 | all classification levels |
| firmware and software signatures | LMS and XMSS (SP 800-208) | all parameters; LMS SHA-256/192 recommended |
| hardware integrity | SHA3-384 or SHA3-512 | internal hardware functions only |

EdDSA is listed in the inventory bullet as an example of an algorithm "not approved in CNSA 2.0 or CNSA 1.0" (S1). The same bullet lists DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, deprecated Diffie-Hellman groups, and pairing-based cryptography. The word "deprecated" in that sentence applies to the Diffie-Hellman groups, not to EdDSA.

The advisory does not say Ed25519 is broken. It does not say EdDSA is weak in the classical sense. It says EdDSA is not an approved algorithm for CNSA 2.0 or CNSA 1.0, and it directs NSS owners to inventory and replace algorithms that are not approved. That is a compliance signal, not a cryptanalysis result.

Two details matter for a vendor claim:

- **Scope.** The advisory is for National Security Systems. The press release addresses "NSS owners, operators, and vendors" (S2). It is not a general mandate for every private-sector system. The migration advice is prudent, but the legal scope is narrower than the headlines.
- **SLH-DSA.** FIPS 205 standardizes SLH-DSA (S7), but the advisory's CNSA 2.0 table does not list it. A product can be NIST-standardized and still not be in the CNSA 2.0 approved table. Conversely, ML-DSA-87 is both a NIST standard parameter set and the CNSA 2.0 signature choice. aiSL uses the latter, which is the stronger position for this advisory.

## NIST: standards versus guidance

FIPS 203, 204 and 205 are standards. FIPS 204 says "This standard specifies ML-DSA" and that ML-DSA is "believed to be secure, even against adversaries in possession of a large-scale quantum computer" (S5). FIPS 203 specifies ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (S6). FIPS 205 specifies SLH-DSA (S7).

NIST IR 8547 is a transition report, not a standard. It "describes NIST's approach to transitioning from quantum-vulnerable cryptographic algorithms" (S8). Its policy sentence is: "NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035" (S9). The EdDSA row in its digital-signature table says "Deprecated after 2030" and "Disallowed after 2035" (S9). The report also records earlier deadlines for high-value and high-impact systems: key establishment by 2030-12-31 and signatures by 2031-12-31 (S9).

That is the correct way to describe the status:

- ML-DSA-87 is standardized in FIPS 204 and approved in the NSA CNSA 2.0 table. It is the highest ML-DSA parameter set.
- Ed25519 is an EdDSA instance specified in RFC 8032; IR 8547 places the EdDSA family on a deprecation path because it is quantum-vulnerable. It is not "broken" by that classification.
- IR 8547 is guidance about when to stop using quantum-vulnerable algorithms. It is not a new algorithm standard and it is not a break announcement.

## Is Ed25519 broken?

No public classical break was found as of 2026-12-06. The checks:

- **IACR ePrint `Ed25519 break`:** 3 results. The newest is 2026/106, "New Quantum Circuits for ECDLP: Breaking Prime Elliptic Curve Cryptography," a quantum circuit and resource-estimate paper, not a demonstrated break (S14, S16). The other results are older implementation and signature-truncation work.
- **IACR ePrint `Ed25519 attack`:** 6 results. The most relevant Ed25519-specific paper is 2025/1259, "Preimage-type Attacks for Reduced Ascon-Hash: Application to Ed25519," which analyzes binding security for reduced-round Ascon-Hash and applies it to Ed25519's hash usage (S15, S17). It is not a signature forgery against deployed Ed25519.
- **CFRG list `Ed25519 break`:** 73 messages. The first page is hybrid-signature and protocol-review traffic, not a break announcement (S18).
- **CFRG list `Ed25519 attack`:** 133 messages. The first page includes a 2026-12-03 protocol review and hybrid-KEM traffic, not a break (S19).
- **NIST:** the CSRC site search is JavaScript-only and returned no server-rendered results (S20). The owning transition document, IR 8547, classifies EdDSA as deprecated and disallowed on a schedule; it does not report a break (S9).

The quantum risk is real but different. Shor's algorithm breaks Ed25519's elliptic-curve discrete logarithm. The NSA advisory treats EdDSA as not approved for NSS, and NIST IR 8547 puts EdDSA on the 2030/2035 deprecation path. That is a migration risk, not a classical cryptanalysis break.

The December 2026 AI discoveries are a separate, unresolved risk. OpenAI and Anthropic say they found weaknesses in "some of the cryptography that protects the internet," that the weaknesses are in the underlying mathematics, and that they have always existed (S28, S29). They also say the findings do not affect NIST's post-quantum standards and are not an immediate threat to the public, and they have withheld the methods and exact discovery timelines (S28). The public statements do not name the affected algorithms (S31). The labs did not say whether exploiting the weaknesses needs a quantum computer or what an attack would cost (S32). It is therefore possible that Ed25519 is among the affected algorithms, but no source opened here says so. That part is `unresolved`.

The 2025/1259 paper is an Ed25519-related result, but it is a reduced-round hash preimage and binding result, not a break of the signature scheme. The 2026/106 paper is a quantum resource estimate for Shor on elliptic curves. Neither changes the deployed-security conclusion.

## The paid fear-mongering question

There is evidence of positioning and lobbying, but not of paid fear-mongering.

- **Public allegations.** Michael Saylor called the quantum scare "marketing" for Anthropic, and a related headline called it "guerrilla marketing" for Cloudflare (S34). David Sacks accused Anthropic of using AI safety fears to push "regulatory capture" (S34). These are quoted allegations from the Google News index, not findings. The article bodies were not opened because the Google News link resolution returned a JavaScript shell.
- **Lobbying reporting.** Headlines report that OpenAI and Anthropic built Washington lobbying operations (S36), and that Anthropic's lobbying angered some employees (S36). That is evidence of political activity, not evidence that anyone paid for the specific advisory or for fear-based coverage.
- **No disclosed funding or paid placement.** No source opened here discloses a payment, contract, sponsored placement or funding tie between a company and the advisory, the CISA statement, or the coverage. The Senate LDA API returned 503 maintenance and OpenSecrets returned a 403 Cloudflare challenge on 2026-12-06 (S52, S53), so the primary lobbying and funding indexes were not checked.
- **Vendor benefit is not proof.** Post-quantum vendors and consultancies benefit from urgency. That is an incentive, not a payment. The advisory itself is a government document with a national-security scope, not a vendor white paper.

The honest verdict is **unresolved**. What would settle it: disclosed lobbying filings that name PQC advocacy, FEC or LDA records tying payments to the advisory or the coverage, contracts between a lab and an advocacy group, disclosed sponsored content, a company statement, a retraction, or a published cryptanalysis paper. Until one of those exists, "paid to fear monger" is an allegation, not a finding.

## aiSL 0.3.0: judgment against the sources

The 0.3.0 posture is cryptographically sound for its stated scope, but the documentation and release distribution are not yet honest enough for a public npm publish.

### What is sound

- **ML-DSA-87 is the right parameter set.** It is the CNSA 2.0 signature algorithm (S1) and the highest ML-DSA parameter set in FIPS 204. CIRG recommends "the highest security level each application can support" and encourages hybrids (S30). Choosing ML-DSA-87 over ML-DSA-65 or ML-DSA-44 is aligned with that advice.
- **The hybrid suite is defensible.** CIRG explicitly encourages hybrids (S30). Ed25519 + ML-DSA-87 gives a classical verifier and a post-quantum anchor, and the verifier floor (`ml-dsa-87`) prevents an artifact from lowering its own strength (S39). The design is stronger than an Ed25519-only anchor and stronger than an ML-DSA-only verifier path for existing Ed25519 tooling.
- **The v3 Merkle construction is correct.** `src/merkle.ts` uses the RFC 6962 leaf `SHA-256(0x00 || eventHash)` and node `SHA-256(0x01 || left || right)`, splits at the largest power of two strictly below the range, and verifies proofs leaf-first (S41). `verifyCheckpoint` recomputes the root from the batch events, so a re-signed wrong root fails (S40). The 1,000-leaf cap and the empty-tree root are handled.
- **The suite verification is fail-closed.** `verifySignatureMap` requires the stored signature keys to equal the canonical suite, requires a public key per entry, enforces the verifier floor, and refuses a missing, extra, duplicate or unknown algorithm (S39). A missing public key is a refusal, not "valid, unchecked."
- **The gate is green.** `npm run typecheck` is clean. `npm test` reports 983 tests, 961 pass, 0 fail, 22 skipped (S47). The actual 0.3.0 build manifest verifies with Ed25519 and ML-DSA-87 (S48). The npm tarball is 161 files, 426,816 packed bytes, with no private-key markers or `.test` files (S50).
- **AuditExport is correctly deprecated as evidence.** Claim 21 says it is Ed25519-only, with no v2 suite, no Merkle root and no inclusion proof, and verifies only with `allowLegacy: true` (S38). That is the honest contract.

### What must change before npm publish

1. **Update `docs/RELEASE.md`.** It still says "released 0.1.2", tags through `v0.1.2`, CI on Node 22 and 24, and 857 passing tests (S46). The repo is 0.3.0, the tag is `v0.3.0`, the CI matrix is Node 24.18.0 only, and the gate is 983/961/22 (S45, S47, S54). A public release cannot ship with a release document that describes a different release.
2. **Make the build manifest consumer-verifiable, or say it is not.** The 0.3.0 manifest and signature are tracked in the git tag (S48), but the npm tarball contains only `artifacts/sbom.json` under `artifacts/` (S50). The public keys are not in the tarball and the repo says they are distributed out-of-band (S42). A npm-only consumer can fetch the manifest from the GitHub tag but cannot verify it without the public PEMs. Either publish the two public keys and fingerprints in a trusted channel with a verification command, or state plainly that the manifest is verifiable only from the git tag plus an out-of-band key. The current middle state is not verifiable by the audience that installs from npm.
3. **Qualify the "break both algorithms" claim.** ADR-046 and Claim 19 say a forger must "break both algorithms or hold both private keys" (S37, S38). That is true for a classical adversary. A quantum adversary breaks Ed25519 with Shor, so the post-quantum guarantee is ML-DSA-87 alone. The claims should say so, and they should say that per-event Ed25519 signatures are not post-quantum. The v3 checkpoint binds batch inclusion to the ML-DSA-87 root; it does not make every event's Ed25519 signature quantum-resistant.
4. **Do not call the hybrid suite "CNSA 2.0 compliant."** ML-DSA-87 is the CNSA 2.0 signature algorithm, but EdDSA is explicitly not approved in CNSA 2.0 or CNSA 1.0 (S1). The accurate sentence is "ML-DSA-87 per CNSA 2.0, with Ed25519 retained for classical compatibility," not "CNSA 2.0 compliant." The repo does not currently make the stronger claim, but the README and release notes should prevent a reader from inferring it.
5. **Document the NIST sunset and the December 2026 lattice result.** NIST IR 8547 lists EdDSA as deprecated after 2030 and disallowed after 2035 (S9). The suite therefore has a shelf life. Separately, Anthropic's lattice result targets ML-DSA and is assessed by CIRG as "galactic" in cost with no practical impact on the standards (S30, S33). The honest note is: ML-DSA-87 remains the right choice today; the result is a reason to keep cryptographic agility, not a reason to delay 0.3.0 or to switch to a smaller parameter set.
6. **State the key-custody tier.** The 0.3.0 manifest's `issuedBy` is "dev key 2026-09-29 + ml-dsa-87 2026-12-03" (S42). Both private keys are one signing host and one key directory; this is one trust domain, not two (S37). The practical attack is key theft, not breaking both algorithms. The release notes should say that 0.3.0 is signed by the dev key set, give the fingerprints, and state that a production or SaaS release needs the production key tier (CI secret or HSM).
7. **Bind the tarball to the signed source.** The manifest's `gitHead` is eafe63c, the pre-sign commit, not the tag commit b5d91da; the tag commit changes only the two manifest artifacts (S45, S48). The manifest's `treeDigest` covers the source tree, not the generated `dist/` that npm installs. `npm publish --provenance` (or an equivalent attestation) would bind the published tarball to the source commit and workflow. Without it, the signed manifest and the npm artifact are two separate trust stories.

### What should be documented honestly, but is not a publish blocker

- **Node floor.** Node 24.18.0 with OpenSSL 3.5.7 performs ML-DSA-87 sign and verify locally (S13). The Node docs footnote says the algorithm requires OpenSSL >= 3.5, not "first added in 24.18.0" (S12). The floor is a tested support policy, not a proven minimum. The README's "native TypeScript execution" phrase describes development; the published bin runs compiled `dist/cli.js` (S44).
- **Package shape.** The package has no `main`, `exports` or `types` field, and no root `src/index.ts`. It is CLI-first. The README calls it a "library + proof suite" (S44). Either add a root export or say that programmatic use is by internal `dist` path and is not a stable API.
- **Docs in the tarball.** The README refers to `DECISIONS.md`, `SECURITY_CLAIMS.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md` and `CURRENT_STATE.md` (S44). None of those files is in the npm tarball (S50). They are available in the GitHub repo, but the npm reader sees dead references. Link to the GitHub URLs or ship the two security documents.
- **Key rotation.** There are no key IDs; rotation is a flag day (S42). The release notes should repeat that, because a consumer who pins a public key has no in-band rotation signal.
- **The NSA advisory's scope.** It is an NSS advisory, not a general legal mandate. The migration advice is sound for everyone, but a compliance claim should say "NSS" when it means NSS (S2).

## Release checklist

| # | action | evidence | blocker? |
|---|---|---|---|
| 1 | Update `docs/RELEASE.md` to 0.3.0: tag `v0.3.0`, Node 24.18.0 only, 983 tests / 961 pass / 22 skipped, and the actual publish order (the tag already exists). | S45, S46, S47, S54 | Yes, truthfulness |
| 2 | Publish the two build public keys and fingerprints with a verification command, or state that the manifest is verifiable only from the git tag plus an out-of-band key; add npm provenance or an equivalent tarball attestation. | S42, S48, S50 | Yes, release integrity |
| 3 | Add the quantum residual: per-event Ed25519 is not post-quantum; the hybrid's post-quantum guarantee is ML-DSA-87 alone; one key directory is one trust domain. | S37, S38 | Yes, overclaim prevention |
| 4 | Add the CNSA 2.0 and NIST sunset note: ML-DSA-87 is approved; EdDSA is not; IR 8547 deprecates EdDSA after 2030 and disallows it after 2035; do not claim the hybrid is CNSA 2.0 compliant. | S1, S9 | Should, documentation |
| 5 | Document the December 2026 lattice result and CIRG's assessment; keep ML-DSA-87; do not delay 0.3.0 for a galactic-cost theoretical result. | S30, S33 | Should, documentation |
| 6 | Clarify the Node floor (tested, not proven minimal) and the package shape (CLI-first; docs not in the tarball; no root export). | S12, S44, S50 | Should, documentation |

## What must not change

- **Do not downgrade ML-DSA-87.** CIRG recommends the highest security level, and ML-DSA-87 is the CNSA 2.0 signature choice (S1, S30).
- **Do not drop Ed25519 without a replacement classical verifier.** The hybrid is a deliberate compatibility and classical-cryptanalysis hedge. Plan its sunset under IR 8547 rather than removing it in a patch release.
- **Do not delay npm publish for the lattice result.** The result is theoretical, requires a large-scale quantum computer, and CIRG says it falls far short of compromising the standards (S30, S33). The release risk is documentation and distribution, not the algorithm choice.
- **Do not claim a break that is not published.** The NSA advisory does not say Ed25519 is broken (S1), the ePrint and CFRG searches found no break (S14 to S19), and the AI findings are withheld (S28). A claim of a break would be a claim the sources do not support.
- **Do not claim CNSA 2.0 compliance for the hybrid.** ML-DSA-87 is approved; EdDSA is not (S1). The accurate claim is narrower.

## Not checked

- **NIST site-wide search results.** The CSRC search page is JavaScript-rendered and returned no server-rendered result list (S20). NIST IR 8547 and FIPS 204 were read directly instead. A complete NIST index search is a gap.
- **OpenSecrets and Senate LDA.** OpenSecrets returned a 403 Cloudflare challenge and the Senate LDA API returned 503 maintenance on 2026-12-06 (S52, S53). The lobbying and funding rows are therefore unresolved, not disproven.
- **The Saylor and Sacks article bodies.** Google News link resolution returned a JavaScript shell, so only the headlines and dates were read (S34). The allegations are quoted at headline level and marked unresolved.
- **The exact algorithms in the OpenAI and Anthropic findings.** The labs say they withheld the methods and timelines (S28, S29), and the public statements do not name the algorithms (S31). Whether Ed25519 is among them is unresolved.
- **Whether Daybreak's models can find cryptographic flaws.** No public source opened here makes that claim. The Daybreak page and the independent reports describe vulnerability discovery, testing and patching, not cryptanalysis (S21, S23, S24).
- **Node 24.18.0 minimality.** The local probe proves 24.18.0 is sufficient (S13). It does not prove an older Node with OpenSSL 3.5 cannot do ML-DSA-87. The Node docs footnote ties the capability to OpenSSL >= 3.5, not to 24.18.0 (S12).
- **The FIPS 204 body parameter-set text.** The PDF's subset font encoding prevented a clean text extraction. The NSA Table I maps ML-DSA-87 to FIPS 204 (S1), and the FIPS 204 page confirms ML-DSA is the standard (S5). A direct body read of the parameter-set section is a gap.
- **The four Anthropic lattice papers.** They were not opened directly. The Hacker News report and the CIRG statement were used for their scope and practical impact (S33, S30). A direct read of the papers is a gap.
- **The CNSA 2.0 FAQ PDF.** It was linked from the CNSA Suite page but not opened. The advisory appendix and the CNSA Suite page were used instead (S1, S3).
- **npm publish itself.** It was not run. The local gate, the build, the pack dry run and the manifest verification were run (S47, S48, S50). The registry still shows 0.2.0 as latest (S49).
