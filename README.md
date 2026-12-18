<div align="center">

<img src="docs/img/logo.svg" width="84" height="84" alt="Casing logo, a cross-section of stacked layers with one amber weak spot">

# Casing

### Case the target, then watch your payload break in.

<sub>Forked from <a href="https://github.com/m0m0x01d/strata">m0m0x01d/strata</a>, created by <a href="https://x.com/m0m0x01d">@m0m0x01d</a> under the MIT licence. This copy is renamed Casing; the original STRATA is the place for stars, issues and pull requests.</sub>

**Casing** is what a burglar does before a job: walk the building, count the doors, find the one that does not lock.<br>
Here the building is a web app. Map its domains, addresses and endpoints, then cut it into seven layers and watch your own payload travel from the page to the data.<br>
One HTML file. No server, no install, nothing leaves your browser.

![single file](https://img.shields.io/badge/app-one%20HTML%20file-f5b301)
![dependencies](https://img.shields.io/badge/dependencies-0-2ea44f)
![labs](https://img.shields.io/badge/labs-17%20built--in%20%2B%205%20community-6f42c1)
![maps](https://img.shields.io/badge/live%20maps-17-1f6feb)
![offline](https://img.shields.io/badge/runs-in%20the%20browser-1f6feb)
![owasp](https://img.shields.io/badge/covers-OWASP%20Top%2010-e5484d)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

<a href="https://fakih-hamid.github.io/Casing/casing.html"><img src="https://img.shields.io/badge/%E2%96%B6%20%20Open%20CASING-in%20your%20browser-f5b301?style=for-the-badge" alt="Open Casing in your browser" height="42"></a>

<img src="docs/img/demo.gif" alt="A Casing lab: opening the SQL injection lab, typing a UNION payload, and watching it travel across all seven layers into a cross-section view that leaks the users table." width="820">

<sub>Type a payload, watch it cross the stack, from keystroke to leaked credentials.</sub>

</div>

## Quick start

Click **Open Casing** at the top, or open `casing.html` in any modern browser. That is the whole app.

```sh
git clone https://github.com/Fakih-Hamid/Casing.git
cd casing

# just open the file
start casing.html               # Windows   ·   open casing.html on macOS   ·   xdg-open casing.html on Linux

# or serve the folder, which turns on the community shelf and the Authoring link
python3 -m http.server 8641     # then visit http://127.0.0.1:8641/casing.html
```

Without cloning: open [`casing.html`](casing.html) on GitHub, click **Raw**, save the page. Progress is kept in your browser's `localStorage` under `casing.progress.v1`.

<div align="center"><br><img src="docs/img/06-foundations.png" alt="Casing's Foundations lab in cross-section: seven layers of one ordinary web request stacked in depth, with a taint trace on the right narrating each layer from the page down to the database." width="880"><br><sub>The Foundations tour, edge-on. Seven layers of a single request, from the page to the database. Every lab is this same machine with a different bug wired in.</sub><br><br></div>

## How it works

Most trainers show you a payload that works. Casing shows you the machine it works on, then lets you break the machine or fix it.

- **One request, seven layers, all at once.** The page, the client code, the wire, the edge, the server, the weak spot and the data. Every layer renders the same input you typed, on every keystroke.
- **Your bytes are amber.** Every byte that came from you is drawn amber at every layer. Nothing else in the UI is warm. You see the exact moment amber stops being data and becomes SQL, HTML, a shell command or a `..` in a path.
- **Real engines, simulated effects.** A real SQL lexer. An XSS scanner that knows which handlers fire on their own. A real MD5 against a wordlist. An IP canonicaliser that turns `2852039166` into `169.254.169.254`. Nothing executes. The `alert()` on screen is a drawing the engine has proven would fire.
- **You type the payload.** An objective completes only when the engine agrees. Type it, or intercept the request and edit the raw bytes. A solve taken from the last hint is labelled as such.
- **Every lab flips to Defender.** Deploy a patch and it is applied for real: benign traffic keeps flowing, attacks die at a layer you can see, and the tempting wrong fixes fail with the reason.
- **Every lab has a live map.** The target drawn the way a bug hunter sees it: company, domains, subdomains, addresses, open ports, endpoints, and the data behind them. Type a payload and watch it travel across the map, box by box.
- **A lab is one data file.** Hand a report or a prompt to an AI and get a new playable lab back. Same instrument, new bug.

## Who it is for

| You are | You use Casing to |
|---|---|
| **A student** | Understand a bug class from the mechanism up. See the quote reach the parser instead of memorising `' OR 1=1`. Start at Foundations, follow the objectives, open hints only when stuck. |
| **A teacher** | Hand out labs with zero infrastructure. One HTML file, runs offline, progress stays on each student's machine. Write a lab for this week's topic in minutes. |
| **Preparing a CTF or an interview** | Drill the OWASP Top 10 and the classic bypasses (WAF blocklists, IP canonicalisation, `..//` collapsing) against engines that reward understanding the grammar. |
| **On an AppSec team** | Turn a real finding into a playable lab the whole team can run, then flip to Defender to settle which fix actually holds. |
| **A developer** | Paste your own code. The lab uses your real function names on the server layer. Watch the one-line fix neutralise the attack. |

Because a lab is data, the catalogue is open-ended. Give [`docs/AI-LAB-BRIEF.md`](docs/AI-LAB-BRIEF.md) to an AI and ask for a lab to learn XSS, a lab built from a bug report or a CVE, a harder version of a lab you finished, or an attack plus defence lab for a finding your team got.

<div align="center"><br><img src="docs/img/infinite-lab.gif" alt="Handing a bug report to an AI with the AI-LAB-BRIEF.md instructions attached: the AI writes and validates a new lab file, and it is immediately playable in the Casing cross-section." width="760"><br><sub>Point an AI at the brief, hand it a report, get a validated, playable lab back.</sub><br><br></div>

The community labs [`ssti-jinja`](labs/ssti-jinja.lab.js), [`blind-sqli`](labs/blind-sqli.lab.js) and [`prototype-pollution`](labs/prototype-pollution.lab.js) were built this way.

## Two ways to play

### Attacker

Pick a lab and you get a working vulnerable app sliced into seven planes. Fly through them in focus mode, or see them edge-on in cross-section (<kbd>Alt</kbd> + <kbd>Space</kbd>, or <kbd>⌥ Option</kbd> + <kbd>Space</kbd> on a Mac). Type the payload, or toggle **Intercept** to pause the lab's virtual request and edit the raw HTTP bytes, URL-encoding included, before sending. Every layer re-derives from those bytes exactly as an origin would decode them.

Each lab carries objectives, the phases of the real attack: break the literal, read withheld rows, exfiltrate the table. They complete only when the engine says so. Hints reveal rung by rung. The last rung shows the payload, and a solve earned that way is labelled.

### Defender

The **Defender** tab lists every lab that ships defence data. The same vulnerable build stays live and you deploy candidate patches: parameterise the query, escape the reflection, check the owner, verify the signature, require a metadata token.

- **Honest traffic still flows.** A search for `lens` still returns products under a parameterised query.
- **Attacks die at a layer, visibly.** Send `' OR 1=1--` at the patched build and the response explains itself: nothing fired, the parameterised query stopped it at L4. The blocking plane turns cold and the input stays live so you can keep probing.
- **Wrong fixes fail on screen.** Hide the errors, `LIMIT 1`, quote wrapping, a string blocklist for SSRF (watch `2852039166` sail past), `HttpOnly` for XSS, algorithm pinning for an unsigned JWT. Each one is shown failing, with the reason. A patch counts only when every vector dies.

<div align="center"><br><img src="docs/img/04-defender.png" alt="Defender mode: a parameterised-query patch deployed against the SQL injection lab. The surface shows 'Nothing fired', and the panel confirms every attack vector dies at layer 4." width="880"><br><sub>Defender mode: the real fix deployed. Every vector dies at L4 and benign search still works.</sub><br></div>

## Live maps

Every lab runs in three steps, shown at the top: **Case it**, **Break in**, **Fix it**. The input sits in one bar at the bottom, whatever the step.

In **Case it** (or <kbd>M</kbd>), the stack is replaced by the target drawn like a workflow canvas, the way a hunter maps a company: each asset is a square with its icon, its details hang under it as small round nodes, and curved wires join them. You see the company, its domains and subdomains, the IP addresses with their AS and reverse DNS, the open ports with the software behind them, the endpoints with their parameters, and what sits behind them. The public internet and the inside of the company are drawn as two zones with their subnets. Dead ends found during recon stay on the board with a dashed outline, the way they do in real notes. Business-logic notes say which rule of the app the bug breaks. The weak spot carries a **Vulnerable** badge and the data an attacker wants carries a **Target** badge.

The map is live. Type a payload in the bottom bar and every box takes the state of its layer, on each keystroke: orange where your bytes travel, red where they turn into code, and a blue **Stopped here** badge where a Defender patch stops them. When the lab is solved, the target turns to **Breached**. Click a box for a short explanation, with a button that jumps to its layer in the stack.

<div align="center"><br><img src="docs/img/08-live-map.png" alt="The live map of the SQL injection lab with a UNION payload typed in: the subdomain, address and port glow amber, the hidden API is red and circled as the bug, the database is marked breached, and the status line says the input reached shop.db." width="880"><br><sub>A UNION payload typed into the live map. The bytes cross the shop, the API turns them into SQL, and the database reads breached.</sub><br><br></div>

The **Walkthrough · real case** button opens the same board as a guided lesson:

- **How a hunter maps it.** A step-by-step walk through the board: how the subdomain was found, which request gave the API away, which error proved the bug. Each step lights up the boxes it talks about.
- **Seen in the wild.** Disclosed HackerOne reports of the same bug, shown on the same board: Shopify's SSRF to the cloud metadata service, a Starbucks SQL injection, a PayPal sign-in XSS, a GitLab file read, a SEMrush negative price. Most labs also map a public incident: TalkTalk, First American, Capital One, the Samy worm, Equifax and others. Every one links to its sources.
- **Made for beginners.** Click any box to learn what a subdomain, a port or an endpoint is. Underlined words open a one-line definition. A button jumps from a box to its layer in the stack.

Every address on a board is fiction: `.lab` names and the IP ranges reserved for documentation, so nothing points at a real machine.

<div align="center"><br><img src="docs/img/07-recon-map.png" alt="The walkthrough of the SSRF lab: public internet and inside zones with their subnets, icons on every box, the import endpoint circled as the bug, the metadata service and the cloud keys highlighted, a business-logic note, and a side panel showing HackerOne report 341876 from Shopify above the Capital One case." width="880"><br><sub>The SSRF lab's board with Shopify's HackerOne report shown on it: the import endpoint, the metadata service and the keys light up.</sub><br><br></div>

## Rocco, step by step

Inside every lab Rocco keeps one instruction on screen, at the top of the right panel: where you are, what to do now, and a button that does it or shows you where. Look at the target, find the weak spot (he makes it blink), reach each objective, fix it, then go to the next lab. Each step ticks itself off as you do it. **Need a nudge?** gives the hints one at a time, and the answer only at the end. Back on the home page, **Continue** takes you to the next lab you have not cracked.

<div align="center"><br><img src="docs/img/10-coach.png" alt="A lab on the Case it step: the map with the vulnerable endpoint blinking and its explanation card open, and Rocco's coach card on the right showing step 3 of 6, Break the SQL string literal, with a hint." width="880"><br><sub>Rocco points at the weak spot, explains it, and gives the next step.</sub><br><br></div>

## Rocco, ranks and XP

The first visit opens a short guide with **Rocco**, a raccoon who cases buildings for a living. He walks through the three steps in five cards and comes back whenever you press **Guide**.

Every lab you crack pays XP: 100 for a clean solve, 60 when a hint or preset did the work, 50 more for a working Defender patch. XP climbs a heist ladder, from Lookout to Picklock, Safecracker, Inside man and Mastermind. Your rank sits on the home page and in the lab bar, and cracked labs get a stamp in the catalog. Progress stays in your browser.

<div align="center"><br><img src="docs/img/09-guide.png" alt="The welcome guide: Rocco the raccoon next to a speech bubble explaining step 1, Case it, with Back and Next buttons." width="760"><br><sub>Rocco explains the steps on the first visit.</sub><br><br></div>

The map is a canvas you can work with: drag the background to move, scroll or use the buttons to zoom, drag any box to rearrange the board, and click a box for a short explanation of what it is and why it matters.

## The seven layers

Every lab is the same instrument with a different bug wired into it. Your input enters at the top and falls through the stack. The dashed trust boundary is where a byte you control gets to make a decision it should not.

```mermaid
flowchart TD
    IN(["⌨️  your input, drawn amber at every layer"]):::taint
    L0["<b>L0 · Surface</b><br/>the page the victim sees"]
    L1["<b>L1 · Client</b><br/>browser code · the DOM · the URL bar"]
    L2["<b>L2 · Request</b><br/>the HTTP bytes on the wire"]
    L3["<b>L3 · Edge</b><br/>proxy · WAF · CDN"]
    L4["<b>L4 · Server</b><br/>the application code"]
    BND{{"⚠  trust boundary: data becomes a decision"}}:::bound
    L5["<b>L5 · The weak spot</b><br/>parser · authz · crypto · the missing check"]:::hot
    L6["<b>L6 · Data</b><br/>database · DOM tree · the outcome"]
    IN --> L0 --> L1 --> L2 --> L3 --> L4 --> BND --> L5 --> L6
    classDef taint fill:#f5b301,stroke:#b8860b,color:#1a1a1a,font-weight:bold;
    classDef hot fill:#ffe8a3,stroke:#b8860b,color:#1a1a1a;
    classDef bound fill:#e5484d,stroke:#a5121a,color:#ffffff,font-weight:bold;
```

Each lab has its own taint signature, and the signature is the lesson. DOM XSS tunnels through the client and skips the network: the request, edge and server planes go dark because the fragment never leaves the browser. The WAF lab stops amber at the edge until you slip past its grammar. CSRF's amber never crosses the boundary at all: you attack the victim's browser and the cookie rides along by itself.

## The labs

17 built-in labs cover Foundations and the OWASP Top 10. Ten of them flip to Defender.

<div align="center"><br><img src="docs/img/01-catalog.png" alt="The Casing catalogue: labs grouped by OWASP category as cards, each showing a severity chip, difficulty, a signature strip and a 'defender edition' tag, with a sticky track-nav pinned at the top." width="880"><br><sub>The catalogue, grouped by category. Each card shows severity, difficulty, taint signature and whether it flips to Defender.</sub><br></div>

| # | Lab | Category | Difficulty | Obj. | Severity¹ | Defender | Intercept |
|:--|:--|:--|:--|:-:|:--|:-:|:--|
| LAB 00 | How a web app is wired | Foundations | Beginner | tour | | | |
| A01 | IDOR in the account page | Broken Access Control | Apprentice | 2 | `HIGH 7.5` | ✅ | query |
| A01 | Path traversal in a docs viewer | Broken Access Control | Apprentice | 2 | `HIGH 7.7` | ✅ | query |
| A01 | CSRF, the browser as deputy | Broken Access Control | Practitioner | 3 | `HIGH 8.8` | ✅ | none, that is the lesson |
| A02 | Passwords stored as unsalted MD5 | Cryptographic Failures | Apprentice | 2 | `HIGH 7.4` | | offline |
| A03 | UNION-based SQL injection | Injection | Apprentice | 3 | `CRIT 9.8` | ✅ | query |
| A03 | Reflected XSS in the search response | Injection | Apprentice | 2 | `MED 6.1` | ✅ | query |
| A03 | DOM XSS in an innerHTML sink | Injection | Practitioner | 3 | `MED 6.1` | ✅ | fragment |
| A03 | Reflected XSS behind a blocklist WAF | Injection | Practitioner | 3 | `MED 6.1` | ✅ | query |
| A03 | OS command injection in a ping utility | Injection | Apprentice | 2 | `CRIT 9.8` | ✅ | query |
| A04 | Checkout trusts a price from the browser | Insecure Design | Apprentice | 2 | `HIGH 8.1` | | JSON body |
| A05 | Config and backup files served to the world | Security Misconfiguration | Apprentice | 3 | `HIGH 7.5` | | path |
| A06 | A 9-year-old markdown library | Vulnerable and Outdated Components | Practitioner | 2 | `HIGH 8.8` | | form |
| A07 | Username enumeration + no rate limit | Authentication Failures | Practitioner | 3 | `CRIT 9.8` | | login |
| A08 | A JWT the server never verifies | Software and Data Integrity | Practitioner | 2 | `CRIT 9.1` | ✅ | JWT header |
| A09 | An account takeover nobody sees | Logging and Monitoring Failures | Practitioner | 2 | `LOW 3.7` | | offline replay |
| A10 | "Import image from URL" fetches anything | Server-Side Request Forgery | Practitioner | 3 | `CRIT 9.8` | ✅ | JSON body |

<sub>¹ Typical CVSS 3.1 base score for the bug class.</sub>

Five community labs live in [`labs/`](labs/): `open-redirect` (the annotated reference), `xss-waf-plus`, `ssti-jinja` (SSTI to RCE), `blind-sqli` (boolean-oracle extraction) and `prototype-pollution` (a deep merge that writes to every object).

## Write your own lab

A lab is data: layers, presets, a pure `analyze(q)`, per-layer renderers, a taint signature, objectives with hint ladders, an optional Defender edition and an optional recon map. It is validated and smoke-run on load against a battery of hostile probes. If `CASING.registerLab()` accepts your object, your lab appears in the catalogue, runs in the seven-plane instrument and works with Intercept and Defender.

- [`docs/AI-LAB-BRIEF.md`](docs/AI-LAB-BRIEF.md): written to hand to an AI. The request shapes, every file to deliver, the full contract and a verify-before-handover loop.
- [`docs/AUTHORING.md`](docs/AUTHORING.md): the same contract for a human. Helper library, style guide, pre-submit checklist.
- [`templates/lab-template.js`](templates/lab-template.js): a commented scaffold to copy, with a `defense` skeleton.
- [`labs/xss-waf-plus.lab.js`](labs/xss-waf-plus.lab.js): a complete worked example with a Defender edition.

```sh
node scripts/casing.mjs new my-lab                  # scaffold labs/my-lab.lab.js
node scripts/casing.mjs validate labs/my-lab.lab.js # the page validator, headless
# then open casing.html and drop the file on the catalogue
```

## Loading external labs

Two ways in, with two different trust models.

| | Drag and drop a local file | Community shelf |
|---|---|---|
| **How** | Drop any `…lab.js` calling `CASING.registerLab({...})` onto the catalogue | Fetch a published `catalog.json`, click **Load** |
| **Validation** | Validator + engine smoke-run | Same, inside the sandbox |
| **Trust** | Local code with the page's full privileges. Only load files you trust. | SHA-256 checked against the catalogue entry, then run in a sandboxed worker: no DOM, no `localStorage`, no network, output sanitised on the way back |
| **Intercept** | All wire types, custom included | Standard wire types |

The community shelf is the only network request Casing ever makes, and only when you click Fetch. A missing or mismatched hash is refused. The hash proves the file you fetched is the file the publisher catalogued, nothing more. Publish your own catalogue by dropping `labs/` and `catalog.json` on any static host; refresh hashes with `node scripts/casing.mjs catalog`.

## Keys

On a Mac, Alt is the <kbd>⌥ Option</kbd> key.

| Keys | Action |
|:--|:--|
| <kbd>Alt</kbd> + <kbd>↑</kbd> / <kbd>↓</kbd>, or <kbd>j</kbd> / <kbd>k</kbd> | move through layers |
| <kbd>Alt</kbd> + <kbd>0</kbd> to <kbd>9</kbd> | jump to a layer |
| <kbd>Alt</kbd> + <kbd>Space</kbd> | cross-section view, every layer at once |
| <kbd>Enter</kbd> | fire the payload |
| <kbd>M</kbd> | switch between Case it (the live map) and Break in (the stack) |
| <kbd>Esc</kbd> | close popup, then intercept, then back to the catalogue |

Scrolling inside a layer scrolls its content. The wheel only changes layers when there is nothing left to scroll. Add `?perf` to the URL for a timing HUD.

## Tooling and tests

The app has zero dependencies and no build. The CLI and the tests only need Node.

```sh
node scripts/casing.mjs new <id>          # scaffold labs/<id>.lab.js
node scripts/casing.mjs validate labs/…   # run the page validator against lab files
node scripts/casing.mjs hash labs/…       # SHA-256 for a catalogue entry
node scripts/casing.mjs catalog           # refresh labs/catalog.json hashes
node scripts/casing.mjs check             # syntax-check the engine

node tests/engine.test.mjs      # validator, reveal/benign invariants and recon maps, every lab
node tests/regression.test.mjs  # per-lab behavioural regression
node tests/sandbox.test.mjs     # the worker protocol in a VM
node tests/labs.test.mjs        # disk labs validate, catalogue hashes current
```

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the four suites, the validator and a catalogue-freshness check on every push. The engine test also fails if any `</script>` appears before the final one, since a payload string closing the page's own script tag is the most dangerous typo in a single-file app.

## Layout

```
casing.html                  the entire app + the 17 built-in labs
docs/
  AI-LAB-BRIEF.md            hand this to an AI to generate a new lab
  AUTHORING.md               the lab format, helper library, style guide
  img/                       screenshots used by this README
templates/lab-template.js    scaffold to copy
labs/                        community labs + catalog.json (SHA-256 pinned)
scripts/casing.mjs           CLI: new · validate · hash · catalog · check
tests/                       engine · regression · sandbox · lab-file suites
.github/workflows/ci.yml     runs everything on push
```

## Threat model

- **The app executes nothing.** Payloads are analysed. Effects are simulated once the engine proves they would fire.
- **A lab file you load by hand is local code** with full page privileges. Validation checks the shape of the file and nothing about its safety. Only load files you trust.
- **Shelf labs are hash-pinned and sandboxed**, and their output is sanitised. A catalogue is only as trustworthy as its publisher.
- **Nothing is sent anywhere.** Your progress lives in your browser.

## Licence

[MIT](LICENSE). The original work is by [@m0m0x01d](https://github.com/m0m0x01d); this fork keeps the licence and the credit.

<div align="center">

<img src="docs/img/logo.svg" width="60" height="60" alt="Casing">

<sub>Open <code>casing.html</code> and watch your payload cross the stack.</sub>

</div>
