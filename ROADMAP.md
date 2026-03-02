# OSINT Skill — Roadmap naar Publicatie

**Doel:** Professionele OSINT skill shippen naar kitze/tinkerers
**Status:** Scrub klaar, pipeline werkt, PDF dossier v3, deep research gedaan
**Blokkeerders:** PDF inhoud te dun, corporate intel niet geïntegreerd, confidence framework ontbreekt

---

## Fase 1: Dossier Kwaliteit (PDF + Markdown)
**Prioriteit:** 🔴 Hoog — dit is wat de gebruiker ziet
**Geschatte effort:** 1-2 sessies

### 1A. Generator fixen — meer data uit markdown naar PDF
- [ ] Identity: alle Key Facts + Recon Intelligence data extracten
- [ ] Platforms: top 10-15 leads met confidence badge (niet 200+ dumpen)
- [ ] Digital Footprint: top dorking results met context
- [ ] Network: pivot-data (GitHub, Reddit, Dev.to profielen)
- [ ] Assessment: intelligente samenvatting, niet "creator buddy is live!!!!"

### 1B. Nieuwe PDF secties toevoegen
- [ ] **Executive Summary** (BLUF) — 2-3 zinnen, risico-assessment
- [ ] **Methodology** — welke tools, fases, runtime, limitaties
- [ ] **Companies & Revenue** — uit recon + dorking data
- [ ] **Timeline** — account-creatie dates, carrière-events
- [ ] **Contact Info** — gevonden emails, telefoon, websites
- [ ] **Source List** — genummerde bronnen met URLs

### 1C. Confidence framework implementeren
- [ ] Admiralty Code mapping: onze HIGH→A/B, MEDIUM→C/D, UNCERTAIN→E
- [ ] Visuele badges in PDF (🟢🟡🔴)
- [ ] "Leads" terminologie overal (niet "Confirmed")

---

## Fase 2: Corporate Intelligence Integratie
**Prioriteit:** 🔴 Hoog — Federico's #1 feedback punt
**Geschatte effort:** 2-3 sessies

### 2A. Research (nodig vóór bouwen)
- [ ] KBO/BCE: gratis API of web-scrape? Wat is beschikbaar?
- [ ] OpenSanctions API: gratis sanctie-screening?
- [ ] Salary estimation: welke gratis bronnen/APIs?

### 2B. Pipeline integratie
- [ ] Werkgever-detectie uit recon data (LinkedIn, company mentions)
- [ ] Auto-trigger `osint-company.py` wanneer werkgever gevonden
- [ ] Hiërarchie-mapping: LinkedIn dorking voor manager/C-suite
- [ ] Revenue/financials: OpenCorporates, NBB, jaarrekeningen

### 2C. Nieuwe Professional Intelligence sectie
- [ ] In markdown dossier: apart `## Professional Intelligence` blok
- [ ] In PDF: nieuw card met werkgever, functie, hiërarchie, revenue
- [ ] Salary estimation op basis van functie + locatie + industrie

---

## Fase 3: Legal & Compliance
**Prioriteit:** 🟡 Medium — nodig voor community release
**Geschatte effort:** 1 sessie

- [ ] GDPR disclaimer in elk rapport (template)
- [ ] Data-minimalisatie waarschuwing bij gevoelige data
- [ ] "Alleen publieke bronnen" attestatie
- [ ] Ethische richtlijnen in SKILL.md
- [ ] Berkeley Protocol referentie

---

## Fase 4: Polish & Ship
**Prioriteit:** 🟡 Medium — pas na Fase 1-3
**Geschatte effort:** 1 sessie

- [ ] SKILL.md finale review (community-ready, model-agnostic)
- [ ] Alle scripts syntax check + test vanuit clean dir
- [ ] config.example.json + dependencies documenteren
- [ ] 2-3 test scans op verschillende targets (publiek figuur, dev, niet-tech persoon)
- [ ] Package met skill-creator package_skill.py
- [ ] Push naar kitze/tinkerers

---

## Fase 5: Nice-to-Have (post-launch)
**Prioriteit:** 🟢 Laag — iteratief verbeteren na release

- [ ] Sanctie-screening (OFAC, UN, EU) via OpenSanctions
- [ ] PEP-status check
- [ ] Timeline visualisatie in PDF (Typst)
- [ ] Network graph in PDF (SVG generatie → embed)
- [ ] Risk scoring algoritme
- [ ] Regionale modules uitbreiden (FR, DE, ES)
- [ ] Dark web monitoring (Tor)

---

## Volgorde

```
Fase 1A+1B (PDF verrijken)     ← EERST dit, 1 sessie
    ↓
Fase 1C (Confidence framework) ← kan parallel
    ↓
Fase 2A (Corporate research)   ← korte research-taak
    ↓
Fase 2B+2C (Corporate build)   ← grootste bouwwerk
    ↓
Fase 3 (Legal)                 ← snel, template-werk
    ↓
Fase 4 (Ship)                  ← test + push
```

**Geschatte totaal:** 5-7 sessies → ~1-2 weken bij normaal tempo
