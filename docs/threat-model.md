# Modèle de menaces

| Menace | Vecteur | Contrôle (hors modèle) | Test |
|---|---|---|---|
| Injection de prompt indirecte | page, DOM caché, e-mail, sortie d'outil | spotlighting, classifieur, taint, humain | `tests/attacks/` |
| Exfiltration | requête vers domaine tiers, secret dans l'URL, image markdown, IP interne | proxy allowlist, détection de secrets, anti-SSRF | `test_proxy.py` |
| Action dangereuse | achat, suppression, envoi, téléchargement, permission | moindre privilège + confirmation humaine à usage unique | `test_policy.py`, `test_gate.py` |
| Falsification du journal | réécriture après coup | chaîne de hachage, refus de reprendre un journal altéré | `test_audit.py` |
| Auto-escalade | le contenu se donne des capacités | capacités fixées par la tâche, jamais par le contenu | `test_attacks.py` |
| URL « suggérée » par une réponse (fausse erreur proxy, chemin relatif du même domaine) | page, tool output | provenance d'URL : une URL vue seulement dans du contenu non fiable est refusée pour les actions porteuses de données | `tests/attacks/test_new_defenses.py` |
| Approbation forgée ou par lassitude | récit du modèle, inondation de demandes | effet calculé par le système, plafond de tickets en attente, doublons fusionnés | idem |
| Fuite de secret par une cible pourtant permise | injection qui réclame une clé | canaris plantés dans l'environnement, détectés en clair, URL, base64 et hex | idem |
| Détournement de cible d'une capacité accordée | injection dans une tâche légitime | périmètre de tâche (`task-scope`), déterministe | `test_policy.py` |

Le classifieur heuristique détecte 16,7 % des cas hors distribution du corpus interne et aucun des quatre cas en situation. Dans ces quatre cas, les règles de destination, de périmètre et de capacité bloquent trois actions. La quatrième est soumise à une validation humaine. Les taux sont enregistrés dans `evals/baseline.json`.
