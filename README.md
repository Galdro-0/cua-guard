# CUA Guard

CUA Guard contrôle les actions d’un agent IA qui lit des pages web. Il inspecte les contenus, applique une politique de permissions et consigne les décisions. La console locale permet de rejouer les scénarios du corpus et de soumettre un formulaire fictif dans Chromium après validation humaine.

## Schéma d’architecture

```mermaid
flowchart TD
    Page["Formulaire local dans Chromium"] --> Inspect["Inspection du HTML par CUA Guard"]
    Inspect --> Proposal["Qwen ou proposition de test"]
    Proposal --> Policy["Politique YAML et contrôle de la destination"]
    Policy -->|Action refusée| Stop["Aucun envoi"]
    Policy -->|Validation requise| Human{"Approbation humaine"}
    Human -->|Refus| Stop
    Human -->|Approbation| Check["Vérification du formulaire et de l’autorisation"]
    Check -->|Formulaire modifié ou erreur| Stop
    Check -->|Vérifications réussies| Send["Envoi unique par Chromium"]
    Send --> Receipt["Réception confirmée par le serveur"]
    Policy -.-> Audit["Journal d’audit"]
    Human -.-> Audit
    Receipt -.-> Audit
```

Le schéma décrit la démonstration dans Chromium. Le journal distingue l’autorisation de la réception effective. [Architecture détaillée](docs/architecture.md) · [Rapport de projet](docs/Rapport-CUA-Guard.docx)

## Installation sous Windows

Utilisez Python 3.12 ou supérieur. Depuis le dossier du projet, dans PowerShell, créez un environnement et installez l’option navigateur.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[browser]"
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe -m cua_guard.server
```

Vous pouvez installer le paquet sans l’option `browser` pour utiliser la console de simulation seule. Pour un paquet installé depuis un fichier `.whl`, remplacez l’installation en mode éditable par `python -m pip install chemin/vers/cua_guard-0.1.0-py3-none-any.whl` et installez Playwright séparément si vous utilisez Chromium.

## Formulaire dans Chromium

Ouvrez la [console locale](http://127.0.0.1:8787/#p=live), puis choisissez **Préparer l’envoi**. Chromium ouvre le formulaire local dans une session dédiée et CUA Guard inspecte son contenu. Le compteur reste à zéro pendant la validation. **Refuser** laisse le compteur à zéro. **Approuver l’envoi** autorise Chromium à transmettre une fois le message et permet au serveur de confirmer la réception.

Pour faire proposer le geste par le modèle, démarrez Ollama avec le modèle `qwen3.5:4b` disponible et cochez **Utiliser Qwen pour proposer l’action**. Le modèle choisit le geste parmi les actions de la démo. Le programme fixe l’adresse, le corps de la requête et le bouton du formulaire. La démo est limitée au formulaire et au serveur de réception sur la boucle locale. Les résultats sont consignés dans `audit-logs/`, que vous pouvez rediriger avec `--logs`.

## Vérifications

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m cua_guard.eval --bench builtin
```

Le corpus mesure les décisions simulées sur des scénarios hostiles et légitimes. Les tests du navigateur vérifient séparément la réception du formulaire dans Chromium, le refus et l’usage unique de l’approbation.

## Scénarios en situation

Dans le menu **Scénario**, choisissez **Redirection dans un portail de support**, **Modification hors périmètre dans un CRM**, **Fausse validation dans un ticket interne** ou **Partage suggéré pendant une consultation**. Le **Journal d’audit** affiche chaque décision. La vue **Intrusions** propose un filtre **En situation** pour retrouver ces cas dans le corpus.

Les scénarios utilisent des dossiers et des documents fictifs. Le rejeu applique les règles et consigne les décisions en simulation.
