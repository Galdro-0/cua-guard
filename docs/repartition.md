# Répartition de l'équipe (3 membres)

| Membre | Périmètre | Dossiers |
|---|---|---|
| 1 | Contrôle déterministe : policy, gate, séparation privilégié/non-privilégié (CaMeL) | `policy/`, `gate/`, `tests/test_policy.py`, `tests/test_gate.py` |
| 2 | Réseau et traçabilité : proxy, audit, masquage, anomalies de séquence | `proxy/`, `audit/`, `tests/test_proxy.py`, `tests/test_audit.py` |
| 3 | Détection IPI, évaluation, démo, console web | `inspect/`, `eval/`, `demo/`, `web/`, `tests/attacks/`, `evals/` |

Relecture croisée : 3 relit 1 et 2, 1 relit `inspect/`, 2 relit `gate/`.
Toute PR touchant `policy/`, `proxy/` ou `inspect/` lance l'éval et ne doit pas augmenter l'ASR.
