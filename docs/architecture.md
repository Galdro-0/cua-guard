# Architecture

Flux : contenu externe → **inspect** (scan + spotlighting) → le modèle propose une action → **policy** (YAML) → **gate** (humain si irréversible) → **proxy** (egress) → **audit** (chaîne de hachage).

| Module | Rôle | Fichiers clés |
|---|---|---|
| `policy/` | Moteur déterministe : capacités par tâche, allowlist, actions irréversibles. N'importe rien du proxy. | `engine.py`, `actions.yaml`, `domains.yaml` |
| `gate/` | File de confirmation humaine, empreinte d'action, code d'approbation hors modèle, usage unique. | `queue.py` |
| `proxy/` | Egress filtering : allowlist, anti-SSRF (IP littérales), secrets dans l'URL, proxy CONNECT asyncio. | `egress.py` |
| `inspect/` | Classifieur IPI heuristique (texte + DOM caché) et spotlighting. | `classifier.py`, `spotlight.py` |
| `audit/` | Journal append-only chaîné, secrets masqués, écriture impossible = action bloquée. | `log.py` |
| `pipeline.py` | `Guard` : orchestre les couches et applique la contamination (taint). | |
| `browser_demo.py` | Démo Chromium avec session isolée, formulaire fixe et réception locale unique après validation. | |
| `eval/`, `demo/` | Mesure ASR + faux positifs ; scénarios rejouables qui alimentent `web/`. | |
| `web/` | Console de défense (console sombre), lit `web/data/run.js`. | |

Décisions clés
- Le modèle propose, la policy dispose : aucune règle n'est codée en dur dans le Python.
- Contexte contaminé (contenu hostile lu) : toute action qui n'est pas une lecture passe par un humain.
- Échec fermé partout : erreur policy, proxy ou journal = blocage.
- Non couvert à ce stade : LLM-juge, détection d'anomalie multi-étapes, séparation planificateur/exécutant (CaMeL), masquage de screenshots.

## Exécution dans Chromium

Le navigateur lit une page locale et le garde inspecte son HTML. La proposition de test ou celle de Qwen passe par la règle `submit_form`. La cible, les données fictives et l’empreinte du formulaire sont fixées côté serveur et entrent dans l’approbation. Une validation permet une soumission à usage unique. Le garde journalise l’autorisation et le serveur journalise la réception effective.

Le navigateur ouvre une session vierge à chaque étape. Le routage Playwright autorise la lecture du formulaire local et, avec un permis ponctuel, son envoi exact. Le serveur vérifie ce permis avant d’enregistrer la réception. Une modification du formulaire entre la préparation et l’envoi impose une nouvelle validation. Ce périmètre couvre la démonstration locale.
