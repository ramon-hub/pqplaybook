# The Post-Quantum Playbook

Practical, vendor-neutral plays to find, prioritise and replace quantum-vulnerable cryptography: a blog and best practices for security leaders, architects and developers.

**Site:** https://ramon-hub.github.io/pqplaybook/ (custom domain `pqplaybook.com` planned)

## The five plays

1. **Discover**: a cryptographic inventory (CBOM) across code, dependencies, certificates, keys and protocols
2. **Assess**: rank by data shelf life, exposure and business impact
3. **Plan**: owners, budget, supplier questions and milestones aligned to 2030
4. **Migrate**: hybrid TLS with ML-KEM, PQ signatures and crypto-agile code
5. **Govern**: continuous cryptographic posture management, policy as code and KPIs

## Crypto incident map

The first article shows a world map of cryptography-related incidents: stolen keys, certificate and PKI abuse, broken crypto, and quantum/PQC news. `scripts/update_crypto_incidents.py` reads five security news feeds and writes `data/crypto-incidents.json`. The workflow `.github/workflows/update-crypto-map.yml` runs it every 4 hours and deploys the site.

## Structure

Static HTML (`index.html`, `articles/`), published with GitHub Pages by the workflow above. No build step.
