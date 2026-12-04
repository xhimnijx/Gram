# AI legal and compliance report — Gram, no-sale research launch

> **AI role-play experiment — not legal advice, not a lawyer, no attorney-client relationship; a real qualified lawyer must review before any launch.**

> **AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.** Written by the AI in the lawyer/compliance role; no lawyer or regulator has reviewed it and no privilege attaches. Scope: the experiment's no-sale, no-value research launch (D22 pending), **not** a value-bearing mainnet ([mainnet runbook](../MAINNET-SWITCHOVER.md): Gate 0, item 6 unmet).

**Assumption:** the owner appears UK-resident (Europe/London clock, UK hosting/network, UK copy). That is unverified; elsewhere, local advice replaces the UK parts. Law stated at 2026-12-04, flagged where moving (UK regime 25 Oct 2027; EU AML 10 Jul 2027; US legislation unsettled). "Likely" means likelihood, not clearance.

## 1. What the project is, and is not

**What it is.** Gram is an MIT-licensed research prototype of a post-quantum private payment protocol (SMILE lattice ring signature; Python reference and cross-checking Rust implementation). The site says "**This is not a cryptocurrency. There is no launched network, no token, no sale, and no security claim**" ([site/index.html](../../site/index.html)); the README says "no value, not audited, not a currency" and "do not use it to move money" ([README.md](../../README.md)). Genesis is burned ([GENESIS.md](../GENESIS.md)); 10% of each block's emission is booked to a treasury entry no rule can spend ([TREASURY.md](../TREASURY.md)); no premine, founder allocation, revenue, price, market or sale. The unit is obtained only by mining or an optional free faucet ([FAUCET.md](../FAUCET.md)); amounts are public and no confidentiality claim is made. Experiment rules ban sale, custody, exchange and financial return ([EXPERIMENT-AI-ONLY.md](../EXPERIMENT-AI-ONLY.md), D20); the launch analysed is "a monitored research network with no value" (D22, pending).

**What it is not.** Not money, e-money, a payment service, a security (§3), custody, an exchange, a money transmitter, an adviser, a charity, a currency or an audited system — on current facts, not permanently.

| Fact | Legal effect (high level) | Residual risk |
|---|---|---|
| No sale, presale, subscription or fee | Removes the usual "investment of money", MiCA public-offer rules, and ordinary UK promotion/AML triggers. | Regulators look at substance; non-cash consideration or a later market changes it. |
| No value and no market | Money transmission, e-money, consumer-credit and most consumer-sale concerns unlikely; AML/KYC unlikely to attach. | "No value" is economic, not legal; a third party can create a market. |
| Burned genesis and treasury; no insider supply | Strongest factual answer to "profits from the efforts of others": no promoter supply or treasury to profit. | Does not stop promotion; a later treasury/allocation is a stop condition (§8). |
| "Not a currency" on the site | Avoids implying monetary status; supports no-financial-advice framing. | Classification follows function and activity, not the label. |

**Why this does not eliminate risk.** (1) **Value is exogenous:** a third-party market makes the project value-bearing even if the site is unchanged, flipping the securities/MiCA/AML analysis. (2) **Marketing is action:** "mine now", "early", price or listing talk can create the profit expectation the design avoids. (3) **Disclaimers are evidence, not immunity:** they cannot exclude fraud, misrepresentation, death/personal injury or unreasonable B2B exclusions ([UCTA 1977](https://www.legislation.gov.uk/ukpga/1977/50/contents)). (4) **Bugs and wording are legal risk:** unaudited code plus a security claim is a misrepresentation/negligence claim, and "no token" must become "no token sale, no token offering, no market" at launch. (5) **Privacy, sanctions and trademark apply regardless of value.**

## 2. Entity and jurisdiction options (non-advice, high level)

**Current position: no entity.** The project is run as an individual research project — copyright "Maxim Gil" ([LICENSE](../../LICENSE)), site served from a personal laptop ([site/README.md](../../site/README.md)) — so the individual is contracting party, controller, liable person and taxpayer; no shield, asset holder or company owns the name.

**(a) No entity — individual research project with disclaimers.** Cheapest, most honest match to the no-sale rules. But liability is unlimited (a one-person company would shield little without assets; insurance rarely covers unaudited crypto), and it cannot cleanly hold contracts, grants or IP. Tax is personal: mining rewards are taxed at receipt at sterling value, nil only if genuinely valueless ([HMRC CRYPTO21150](https://www.gov.uk/hmrc-internal-manuals/cryptoassets-manual/crypto21150)); donations may be income. Data protection falls on the individual (privacy notice, possible ICO fee). **Check the university's IP and acceptable-use policies** — hosting a public network from a university-network laptop may breach the latter; the former may claim or require disclosure of IP.

**(b) A crypto-friendly vehicle.**

| Vehicle | Pros | Cons / fit |
|---|---|---|
| **Swiss foundation** ([ZGB Art. 80 ff.](https://www.fedlex.admin.ch/eli/cc/24/233_245_233/en#art_80)) | Purpose-locked, no owners, supervised; credible for IP/neutrality; mature DLT law and [FINMA token guidance](https://www.finma.ch/en/news/2018/02/20180216-mm-ico-wegleitung/). | Five-figure setup/annual supervision, board and admin, hard-to-change purpose, narrow charitable exemption, token issuance may engage AMLA/FINMA; no treasury to dedicate. |
| **Cayman foundation company** | No shareholders, flexible, tax-neutral, DAO-familiar. | Offshore fees; VASP Act may catch issuance/offering; economic substance; no benefit without assets. |
| **Delaware LLC** | Cheap, shield, pass-through tax. | US nexus: securities law, FinCEN/state transmission if custody/fiat, US filings, franchise tax, ownership rules in flux. Wrong signal here. |
| **UK Ltd** | Cheap, shield, credible once there are contracts or paid contributors. | Public registers, accounts, CT/PAYE/VAT, director duties; MLR registration if exchange/custodian; FCA promotion rules and the new regime from 25 Oct 2027. Thin shield if assetless. |

Liability, tax, securities and data protection follow the vehicle: companies separate some liability and file taxes/public data; foundation status locks purpose and invites supervision; offshore status does not change US/EU securities analysis if an offer/sale reaches those markets. MiCA requires a legal person for a non-exempt offer (Art. 4(1)(a)); relevant privacy law (UK GDPR, Swiss FADP or Cayman DPA 2017) still applies, and a privacy notice is required.

**(c) Open-source unincorporated collective.** No legal personality: cannot own the domain, hold IP, contract, receive a grant cleanly or be sued as a body. Contributors may be jointly or severally exposed; tax per person; data-protection roles murky (possible joint controllership). The ethos fits; a DCO/contribution policy plus maintainer role captures most of the benefit; the first asset, payment or contract requires a vehicle.

**Recommendation:** **do not incorporate for the no-sale launch.** Record it, keep the individual project with disclaimers, a donor/contributor policy and the §7 controls. Revisit when money is accepted, contributors are paid, contracts/IP are needed, installers are distributed at scale, or any value/sale/custody/exchange step appears. Then a **UK CLG/CIC** (or Ltd if commercial) is the proportionate first step; a Swiss/Cayman foundation is a later asset-holding structure, not a legitimacy purchase.

## 3. Token and security analysis (US / EU / UK, high level)

The native unit is fungible and transferable and is created as a block reward or given away. "Not a currency" is accurate but not a classification: what matters is whether there is an offer, sale, admission to trading, or a regulated service.

**US** — [*SEC v. Howey*](https://www.law.cornell.edu/supremecourt/text/328/293): investment of money in a common enterprise with a reasonable expectation of profit from the efforts of others. The SEC's [2019 Framework](https://www.sec.gov/corpfin/framework-investment-contract-analysis-digital-assets) applies it to digital assets. [*SEC v. Telegram*](https://www.sec.gov/newsroom/press-releases/2020-146) is the caution: it sold "Grams" for ~$1.7bn, was enjoined **before delivery**, returned $1.2bn and paid $18.5m — purchasers' profit expectations from the issuer's efforts sufficed. Gram has no sale, purchasers, pooled proceeds, promoter allocation, treasury, revenue or appreciation promise; mining rewards are earned by the miner's own work, so Howey elements 1, 3 and 4 are absent. SEC staff's [20 March 2025 statement](https://www.sec.gov/newsroom/speeches-statements/statement-certain-proof-work-mining-activities-032025) supports a non-security view for protocol mining on permissionless proof-of-work networks, but non-binding and changeable. **Conclusion:** low risk while there is no sale, market or return-promotion; not zero, because "investment of money" is construed broadly and a coordinated giveaway can matter.

**EU** — MiCA, [Regulation (EU) 2023/1114](https://eur-lex.europa.eu/eli/reg/2023/1114/oj). Title II governs offers to the public: legal person, white paper and notification, plus marketing rules ([Art. 4](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-4-offers-public-crypto-assets-other)). Exemptions include **offered for free** and **automatic reward for maintenance/validation** (Art. 4(3)(a)-(b)). "Free" is lost where purchasers must provide personal data or the offeror receives fees/benefits; exemptions are lost on communicated intent to seek admission to trading (Art. 4(4)). The CASP regime covers custody, exchange, transfer, placement, advice and portfolio management — the project does none. **Conclusion:** Title II and CASP authorisation likely not engaged; that changes on sale, listing, or custody/exchange/transfer services. The [AMLR 2024/1624](https://eur-lex.europa.eu/eli/reg/2024/1624/oj) and [TFR 2023/1113](https://eur-lex.europa.eu/eli/reg/2023/1113/oj) matter only with CASP status.

**UK** — cryptoassets are generally not specified investments today, so no prospectus or general prohibition. But **financial promotion** rules have caught qualifying cryptoassets since 8 Oct 2023: a communication inviting UK consumers to acquire must come from an authorised/registered/exempt person with risk warnings ([FCA PS23/6](https://www.fca.org.uk/publications/policy-statements/ps23-6-financial-promotion-rules-cryptoassets)); a "mine and keep" campaign needs review. **MLRs 2017** require FCA registration for cryptoasset exchange and custodian-wallet providers ([legislation](https://www.legislation.gov.uk/uksi/2017/692/contents)) — the project is neither. The new regime is coming: SI 2026/102, most provisions in force **25 Oct 2027** ([PS26/18](https://www.fca.org.uk/publications/policy-statements/ps26-18-cryptoasset-perimeter-guidance); gateway from 30 Sep 2026); a network that does not deal, take custody, operate a platform or arrange for others should sit outside, but re-check before and after that date.

**Are mining rewards "consideration"?** Yes in several senses, not automatically a security: **tax** — trade receipts or miscellaneous income at sterling value on receipt, later disposals in CGT ([HMRC](https://www.gov.uk/hmrc-internal-manuals/cryptoassets-manual/crypto21150)); **securities** — payment for validation work, and the SEC staff view above, though a marketed "mine and profit" scheme with promoter benefit is different; **MiCA** — expressly exempt as automatic validation reward; **AML** — FinCEN 2019 treats miners/validators as outside money transmission unless transmitting for others ([FIN-2019-G001](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-certain-business-models)). Pool fees can change the answer.

**If sold, marketed for value or listed:** US registration/exemption and broker-dealer issues; the MiCA free-offer exemption is lost (legal person, white paper/notification or a private route); UK promotion rules and likely AML/authorisation; tax events and consumer expectations. A listing, price feed or "expected return" statement has the same effect without a primary sale — treat it as a new project requiring counsel.

## 4. Terms of use and licence

**MIT implications.** The [LICENSE](../../LICENSE) is MIT plus an appended "experimental, not value-bearing" paragraph. MIT permits commercial and closed use, so it cannot stop a third party building a value-bearing product; it grants **no trademark rights** in "Gram" or "Radix" and **no express patent grant**. The appended paragraph may be ambiguous against MIT's grant — a lawyer should confirm its effect and separate the notice if needed. AI authorship is uncertain (UK computer-generated-works provision; US human authorship), so document AI-assisted contributions, human review and chain of title, and adopt a DCO/contribution policy.

**Draft terms of use — DRAFT FOR A LAWYER, NOT IN FORCE.**

```text
DRAFT TERMS OF USE — for review by a qualified lawyer; not in force.
1. Operator: [LEGAL NAME], [ADDRESS], [EMAIL] (individual project if no entity).
2. Research prototype; no offer. Nothing is an offer, solicitation, recommendation or advice to
   buy, sell or invest; no token is sold or offered; no financial, investment, legal, tax or
   security advice; no fiduciary duty arises.
3. No value; no reliance. Coins have no monetary value, no market and no expectation of profit.
   Do not rely on the site, software or output as accurate, complete, secure or fit for purpose.
4. No warranty. Provided "as is"/"as available", with all faults, to the maximum extent permitted
   by law. Nothing excludes fraud, fraudulent misrepresentation, death/personal injury caused by
   negligence, or liability that cannot lawfully be excluded.
5. Assumption of risk. Software is unaudited and may contain defects; you may lose data, coins (if
   any) or access; you are solely responsible for keys, seeds, passphrases and backups.
6. Prohibited uses: breach of law or sanctions; money laundering, terrorist financing, tax evasion
   or fraud; attacks, overload or unauthorised probing of systems; malware; infringement; marketing
   coins as an investment.
7. Licence: software under MIT; site text/branding (c) Operator; no trademark or name rights.
8. Liability: to the maximum extent permitted by law, no liability for indirect, incidental, special
   or consequential loss, or loss of profit, data, keys or coins; total liability capped at GBP 0
   [or the amount paid, which is zero]. Reasonableness/consumer review required.
9. Governing law: England and Wales; courts of England and Wales; consumer protections unaffected.
10. Changes: continued use is acceptance. Contact: [EMAIL].
```

**Companion statements:** a durable **no-sale statement** ("no token sale, no token offering, no investment, no market, no custody, no expectation of return; research prototype with no value"), a **no-financial-advice** statement, and a **risk warning** ("unaudited; may fail; do not use for money; lost keys are lost"). They must match the site and must not claim an audit, legal review or security level. [SECURITY.md](../../SECURITY.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md) are useful but are not contributor IP terms.

## 5. Privacy and data protection

**What is collected.** The site is static with no JavaScript, analytics or third-party requests ([site/README.md](../../site/README.md)), but runs through Cloudflare Tunnel and Tailscale Funnel to nginx on the owner's laptop; nginx writes `gram.access.log` in default combined format (IP, time, request, status, user-agent, referer). Cloudflare sees request metadata and may set security cookies. The node processes peer IPs by design; per-IP rate-limit buckets are in memory (capped at 1,024); RPC logs client addresses only as a short hash ([RPC.md](../RPC.md)); `node.log` is JSONL, rotated daily with seven compressed copies ([O-4-MONITORING](../O-4-MONITORING.md)). Code inspection found two issues: the **faucet logs the raw client IP** in `faucet.paid`, and persists `faucet-state.json`, mapping payout addresses to last-paid timestamps ([faucet.py](../../radix_testnet/faucet.py)) — pseudonymous personal data if linked to a person. The chain permanently records addresses, amounts and txids; keys stay client-side; no custody.

**GDPR / UK GDPR posture.** The owner is controller for the site, faucet and own node; Cloudflare, Tailscale and GitHub are processors (use their DPAs; check SCCs/UK IDTA for US transfers). Node operators are their own controllers/processors; the project cannot bind them and the notice should say so. The ICO's blockchain guidance is directly relevant: wallet addresses can be personal data where linkable, validators are likely processors unless they have decision-making power, and immutability makes erasure/rectification hard — prefer off-chain storage and design so on-chain data cannot identify a person ([ICO](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/distributed-ledger-technologies/how-does-data-protection-law-apply-to-blockchains/)). The EDPB's final [Guidelines 02/2025](https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en) (7 July 2026) agree and add that retention cannot simply be "the life of the chain" where shorter suffices. The UK [Data (Use and Access) Act 2025](https://www.legislation.gov.uk/ukpga/2025/18) is reforming UK GDPR in phases; the ICO's DLT guidance is under review. Do not rely on a research exemption: it does not remove transparency, security or breach duties.

**Before launch: delete, aggregate, document.** (1) Remove or hash/truncate the raw client IP in `faucet.paid`, and never log IP with a txid/address in an event that survives. (2) Set short retention for nginx/Cloudflare/`node.log` (days, not months), rotate and delete; trim `faucet-state.json` and do not persist peer IPs beyond operational need. (3) Publish a privacy notice before collecting anything: controller/contact, data, purposes (legitimate interests: security/operation), recipients/processors, transfers, retention, rights, the public/permanent nature of on-chain data and possible non-erasability, and no-custody/no-recovery. (4) Run a DPIA screening, record it and check the ICO fee. (5) Add a breach procedure with the 72-hour ICO notification decision ([INCIDENT-RESPONSE.md](../INCIDENT-RESPONSE.md) is a start). (6) No email/KYC requirement, no IP on-chain, no server-side address book; wallet UI warns that the chain is public. (7) Use noreply addresses for contributors: public git history is processing too.

**Wallet data.** The seed is the asset; phishing, malware and lost passphrases are the main risks, with no recovery, freeze or support. Terms, wallet UI and docs should say so; law-enforcement requests should point to the public chain and no-custody design.

## 6. AML, KYC and sanctions

**Why the posture differs.** UK AML obligations attach to cryptoasset exchange and custodian-wallet providers; EU obligations to CASPs; US obligations to MSBs/exchanges. A no-sale, no-custody, no-exchange research network accepts no customer funds, transmits nothing for others, holds no keys for others, operates no order book, has no fiat on-ramp and cannot freeze or return anything. On current facts those regimes are not engaged, and the project should not register as something it is not. The conclusion depends on the facts staying as they are.

**Sanctions are different — they apply to everyone.** It is an offence to make funds or economic resources available to a designated person, or provide services to them, under UK, EU, UN and US regimes. Controls here: screen **paid contributors, contractors, donors and anyone receiving project money or coins with value** against the UK Sanctions List/OFSI, EU and UN lists (and OFAC if any US nexus); keep written records; do not pay people you cannot identify or accept large anonymous donations; add a sanctions/warranty clause to contributor terms; observe UK Russia/Belarus services restrictions when paying for development. The OFSI cryptoasset threat assessment (21 July 2025) is the relevant UK guidance ([PDF](https://assets.publishing.service.gov.uk/media/687e637292957f2ec567c625/OFSI_Cryptoassets_Threat_Assessment.pdf)). Unpaid contributions are lower risk; say so in policy.

**If an exchange, fiat on-ramp, custody, wallet service or sale is added**, the picture changes completely: UK MLR registration plus the 2027 FCA regime; EU CASP authorisation, the AMLR from 10 July 2027 and the Transfer of Funds Regulation travel rule (FATF Recommendation 16 updated June 2025 — [FATF](https://www.fatf-gafi.org/en/publications/Fatfrecommendations/update-Recommendation-16-payment-transparency-june-2025.html)); US FinCEN MSB/state licences, broker-dealer/exchange questions and OFAC; KYC/CDD and enhanced due diligence, transaction monitoring, suspicious-activity reporting, sanctions screening, travel-rule data, an MLRO, training, audit and five-year records. Use a licensed fiat partner and ask whether the project is "arranging" for it. Privacy features are a higher-risk profile for regulated venues: no obligation today, but a future listing barrier and a reason to keep the no-value design.

## 7. Launch checklist from legal

| # | Item | Status 2026-12-04 | Experiment can produce | Human lawyer |
|---|---|---|---|---|
| 1 | Terms of use + e-commerce provider information (name, geographic address, email) | absent | draft (§4) | finalise; UCTA/consumer review |
| 2 | Privacy policy + retention schedule | absent | draft | finalise; DPA/transfer review |
| 3 | No-sale/no-investment/no-advice statements + risk warning | partial (site copy) | draft; align copy | approve wording |
| 4 | Licence/trademark notice; contributor IP policy; AI-contribution notice | MIT only; policy absent | draft | licence/AI-authorship review |
| 5 | Entity decision record + scope statement separating this launch from the mainnet gate | no entity; D22 pending | propose records | residence/tax + gate review |
| 6 | Name/trademark clearance ("Gram"; retire "Radix") | not done; UK "RADIX" marks exist | search summary | clearance opinion, filing |
| 7 | Sanctions/contributor/donor policy and screening record | absent | draft + manual checks | approve policy |
| 8 | Data map/Art 30 record, DPIA screening, processor DPAs | partial (code facts) | draft | review |
| 9 | Security and breach procedure | [SECURITY.md](../../SECURITY.md), [INCIDENT-RESPONSE.md](../INCIDENT-RESPONSE.md) | link/extend | breach-notification review |
| 10 | No-sale controls (no payments, price feeds, listings, presale, donation-for-coins) | design-level | controls/monitoring | sign-off |

**The experiment can** draft these documents, map law/data flows, build checklists, write decision records and make the §5 code fixes. **A human lawyer is required** for entity/tax, securities/MiCA/UK classification, any token design or sale, AML programme/registration, terms/privacy finalisation, trademark clearance, cross-border/consumer advice, insurance and regulator contact. A lawyer must rerun this on final facts.

## 8. Risks and stop conditions

**Stop, preserve records and get counsel immediately if:** a token sale, presale, SAFT, private placement, donation-for-coins, paid access or exchange for value; any marketing of price, return, investment, "early", "listing", scarcity or appreciation; a third-party market, price feed, market maker or listing request; custody, withdrawal, recovery or wallet management for others; a fiat on-ramp, payment processing or fiat/crypto exchange; a treasury, premine or insider allocation; a KYC'd distribution; contact from the FCA, SEC, ICO, a sanctions authority or regulator; a sanctions hit or suspicious large payment; a personal-data breach; a trademark cease-and-desist or confusion complaint (especially "Radix"); a university IP/acceptable-use objection; a contributor IP dispute; a claim of an audit, legal review or security level that did not happen; or being told site content is misleading.

**Baseline controls while the experiment runs:** keep this report and decision records; publish only labelled drafts; never describe the AI role as counsel; accept no money; make no irreversible commitments; monitor the name, site and network for markets; record every legal assumption and change. E-5 / Gate 0 item 6 remains **open**, and this report does not close it.

## Sources

- UK: [PS23/6](https://www.fca.org.uk/publications/policy-statements/ps23-6-financial-promotion-rules-cryptoassets), [PS26/18](https://www.fca.org.uk/publications/policy-statements/ps26-18-cryptoasset-perimeter-guidance), [MLRs 2017](https://www.legislation.gov.uk/uksi/2017/692/contents), [E-Commerce Regs reg 6](https://www.legislation.gov.uk/uksi/2002/2013/regulation/6), [UCTA 1977](https://www.legislation.gov.uk/ukpga/1977/50/contents), [HMRC CRYPTO21150](https://www.gov.uk/hmrc-internal-manuals/cryptoassets-manual/crypto21150), [DUAA 2025](https://www.legislation.gov.uk/ukpga/2025/18), [ICO blockchain guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/distributed-ledger-technologies/how-does-data-protection-law-apply-to-blockchains/), [OFSI threat assessment](https://assets.publishing.service.gov.uk/media/687e637292957f2ec567c625/OFSI_Cryptoassets_Threat_Assessment.pdf), "RADIX" trade marks [UK00003250749](https://trademarks.ipo.gov.uk/ipo-tmcase/page/Results/1/UK00003250749), [UK00801423120](https://trademarks.ipo.gov.uk/ipo-tmcase/page/Results/1/UK00801423120).
- EU: [MiCA 2023/1114](https://eur-lex.europa.eu/eli/reg/2023/1114/oj), [ESMA Art. 4](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-4-offers-public-crypto-assets-other), [AMLR 2024/1624](https://eur-lex.europa.eu/eli/reg/2024/1624/oj), [TFR 2023/1113](https://eur-lex.europa.eu/eli/reg/2023/1113/oj), [EDPB Guidelines 02/2025](https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en), [FATF travel-rule update](https://www.fatf-gafi.org/en/publications/Fatfrecommendations/update-Recommendation-16-payment-transparency-june-2025.html).
- US: [Howey](https://www.law.cornell.edu/supremecourt/text/328/293), [SEC 2019 Framework](https://www.sec.gov/corpfin/framework-investment-contract-analysis-digital-assets), [SEC v. Telegram](https://www.sec.gov/newsroom/press-releases/2020-146), [SEC PoW mining statement](https://www.sec.gov/newsroom/speeches-statements/statement-certain-proof-work-mining-activities-032025), [FinCEN FIN-2019-G001](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-certain-business-models).
- Switzerland/Cayman: [Swiss Civil Code Art. 80](https://www.fedlex.admin.ch/eli/cc/24/233_245_233/en#art_80), [FINMA ICO guidance](https://www.finma.ch/en/news/2018/02/20180216-mm-ico-wegleitung/), [Cayman blockchain guide](https://www.legal500.com/guides/chapter/cayman-islands-blockchain/).

---

**Document control.** Revision 1 · 2026-12-04 · AI role-play experiment, lawyer/compliance role · companion to [EXPERIMENT-AI-ONLY.md](../EXPERIMENT-AI-ONLY.md) · one new file, no edits outside `docs/experiment/AI-LEGAL-REPORT.md` · **AI role-play experiment — not legal advice, not a lawyer, no attorney-client relationship; a real qualified lawyer must review before any launch.**
