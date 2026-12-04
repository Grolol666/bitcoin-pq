# bitcoin-pq

Étude sur la façon de rendre Bitcoin résistant aux ordinateurs quantiques, à partir du code de Bitcoin Core.

Projet personnel et indépendant. Il n'est affilié ni à Bitcoin Core ni aux auteurs des BIP cités, et rien ici n'est une proposition officielle. Le code est expérimental : ne l'utilisez pas avec de vrais fonds.

## Le problème

Bitcoin autorise les dépenses avec des signatures ECDSA et Schnorr sur la courbe secp256k1. Un ordinateur quantique assez grand, avec l'algorithme de Shor, retrouverait la clé privée à partir de la clé publique. Toute pièce dont la clé publique est visible sur la chaîne deviendrait volable.

## Ce que contient ce dépôt

| Fichier | Rôle |
|---|---|
| [`finding.md`](finding.md) | Les constats et les pistes, chacun avec sa couleur d'avancement et, quand le code a été lu, le fichier et la ligne concernés. |
| [`.claude/agents/satoshi.md`](.claude/agents/satoshi.md) | La définition de l'agent Claude Code utilisé pour l'étude : son périmètre et ses règles de travail. |

Le code ne vit pas ici, mais sur un fork de Bitcoin Core :

- **Fork** : [Grolol666/bitcoin](https://github.com/Grolol666/bitcoin), branche [`pq`](https://github.com/Grolol666/bitcoin/tree/pq)
- **Build et tests** : [workflow PQ](https://github.com/Grolol666/bitcoin/actions/workflows/pq.yml), qui compile sous Linux et lance les tests unitaires à chaque push

## Les couleurs de `finding.md`

| Couleur | Sens |
|---|---|
| 🔴 rouge | Idée, théorie. Pas encore vérifiée dans le code. |
| 🟡 jaune | Impact étudié : le code concerné a été lu, les lignes sont citées. |
| 🟢 vert | Implémenté et en test. |
| 🔵 bleu | En route, et au-delà (intégré, publié, proposé). |

Une entrée ne change de couleur que lorsque la preuve existe.

## Où en est l'étude

- **Lecture du code** : les points où Bitcoin Core dépend de la courbe elliptique sont localisés, ainsi que les mécanismes d'extension déjà prévus (nouvelles versions de témoin, nouveaux types de clés tapscript, opcodes `OP_SUCCESS`).
- **Obstacles mesurés** : la limite de 520 octets par élément de script bloque toutes les signatures post-quantiques standardisées, et leur taille diviserait la capacité des blocs par un facteur de l'ordre de 7 à 35 selon le schéma.
- **Premier code** : la validation Pay-to-Merkle-Root de [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) est écrite sur la branche `pq`, derrière un drapeau de script qui n'est activé nulle part, avec des tests tirés des vecteurs du BIP. L'état du build fait foi : voir le workflow ci-dessus.
- **Pas encore fait** : aucune signature post-quantique n'est implémentée. Les règles de relais, l'activation et le portefeuille ne sont pas traités.

Le détail, les chiffres et les sources sont dans [`finding.md`](finding.md).

## Références

- [BIP-360, Pay-to-Merkle-Root](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
- [BIP-361, migration post-quantique et extinction des signatures historiques](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki)
- [Bitcoin Core](https://github.com/bitcoin/bitcoin)
