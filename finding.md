# Bitcoin post-quantique : findings

Étude personnelle, indépendante de Bitcoin Core. Rien ici n'est une proposition officielle.

**Code étudié** : `bitcoin/bitcoin` au commit `52562c9546dc` (4 décembre 2026), cloné dans `.scratch/bitcoin`. Les références `fichier:ligne` pointent vers ce commit.
**BIP lus** : `bitcoin/bips`, cloné dans `.scratch/bips` (BIP-360 v0.12.1, BIP-361).

## Légende

| Couleur | Sens |
|---|---|
| 🔴 rouge | Idée, théorie. Pas encore vérifiée dans le code. |
| 🟡 jaune | Impact étudié : le code concerné a été lu, les lignes sont citées. |
| 🟢 vert | Implémenté et en test. |
| 🔵 bleu | En route, et au-delà (intégré, publié, proposé). |

État au 4 décembre 2026 : aucune entrée 🟢 ni 🔵. Aucun code n'a été écrit.

## Le problème en deux phrases

Bitcoin autorise les dépenses avec deux signatures sur la courbe secp256k1, ECDSA et Schnorr. L'algorithme de Shor, sur un ordinateur quantique assez grand, retrouve la clé privée à partir de la clé publique : toute pièce dont la clé publique est visible devient volable.

Deux fenêtres d'attaque, reprises du vocabulaire de BIP-360 :

- **Exposition longue** : la clé publique est déjà sur la chaîne (P2PK, P2TR, adresses réutilisées). L'attaquant a tout son temps.
- **Exposition courte** : la clé publique n'apparaît qu'au moment de la dépense. L'attaquant doit casser la clé pendant que la transaction attend en mempool.

---

## 1. Où vit la cryptographie vulnérable

### 🟡 F1. Tout passe par deux appels à libsecp256k1

- ECDSA : `CPubKey::Verify` appelle `secp256k1_ecdsa_verify` (`src/pubkey.cpp:283-297`).
- Schnorr : `XOnlyPubKey::VerifySchnorr` appelle `secp256k1_schnorrsig_verify` (`src/pubkey.cpp:236-241`).
- L'interpréteur y arrive par `CheckECDSASignature` et `CheckSchnorrSignature` (`src/script/interpreter.cpp:1706` et `:1731`).

Impact : le point de vérification est étroit. Ajouter un troisième algorithme côté consensus revient à ajouter une troisième branche à cet endroit, plus une bibliothèque de vérification post-quantique à auditer et à intégrer.

### 🟡 F2. La dépense Taproot par clé expose toujours une clé publique

Dans `VerifyWitnessProgram`, un programme témoin v1 de 32 octets avec un seul élément de pile est vérifié directement comme une signature Schnorr contre le programme lui-même (`src/script/interpreter.cpp:1983-1988`). Le programme *est* la clé publique, visible dans la sortie dès sa création.

Impact : toute sortie P2TR est en exposition longue, même si son propriétaire ne dépense que par script. C'est exactement ce que BIP-360 retire.

### 🟡 F3. L'engagement Taproot lui-même repose sur la courbe

`XOnlyPubKey::CheckTapTweak` vérifie l'arbre de scripts par `secp256k1_xonly_pubkey_tweak_add_check` (`src/pubkey.cpp:257-262`), et le bloc de contrôle transporte la clé interne (`src/script/interpreter.cpp:1919-1922`).

Impact : on ne peut pas « désactiver la clé » d'une sortie P2TR existante sans changer de type de sortie. Il faut un nouveau programme témoin.

### 🔴 F4. Autres usages de la courbe, hors dépense

`src/secp256k1/include` contient aussi les modules `ecdh`, `ellswift`, `musig` et `recovery`. Le transport chiffré BIP-324 (`src/bip324.h`) négocie ses clés par ElligatorSwift, puis chiffre en ChaCha20-Poly1305.

Hypothèse à vérifier : un attaquant quantique qui enregistre le trafic pourrait le déchiffrer plus tard. Cela touche la confidentialité du réseau, pas les fonds. Priorité basse.

### 🔴 F5. Le wallet dérive ses clés par arithmétique sur la courbe

BIP-32 non durci additionne des points de la courbe. Les schémas post-quantiques n'ont pas d'équivalent direct pour la dérivation publique (xpub). Je n'ai pas encore lu `src/wallet` ni `src/script/descriptor.cpp` : l'impact sur les descripteurs, PSBT et les wallets en lecture seule reste à mesurer.

---

## 2. Les points d'extension déjà prévus dans le code

### 🟡 F6. Un nouveau type de sortie est possible en soft fork

Tout programme témoin de version ou de taille inconnue est accepté par le consensus (`src/script/interpreter.cpp:2015-2020`) et refusé au relais par le drapeau `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`. Le solveur le classe `WITNESS_UNKNOWN` (`src/script/solver.cpp:165-175`).

Impact : définir un programme témoin v2 se fait sans hard fork. Les fichiers à toucher sont identifiés : `interpreter.cpp` (nouvelle branche dans `VerifyWitnessProgram`), `solver.cpp` et `solver.h` (nouveau `TxoutType`), `addresstype.h:142` (nouveau membre de `CTxDestination`), `policy.cpp:265-341` (règles de relais).

### 🟡 F7. Un nouveau type de clé publique est possible dans tapscript

`EvalChecksigTapscript` ne vérifie Schnorr que pour les clés de 32 octets. Toute autre taille non nulle réussit côté consensus, et le commentaire du code dit explicitement que les futurs types de clés doivent s'insérer là (`src/script/interpreter.cpp:377-392`).

Impact : un `OP_CHECKSIG` post-quantique peut être introduit par simple taille de clé, sans nouvel opcode. Deux limites : la taille des éléments bloque cette voie telle quelle (F9), et une clé SLH-DSA-128s fait 32 octets comme une clé Schnorr, donc la taille seule ne suffit pas à désigner ce schéma.

### 🟡 F8. Des opcodes libres existent

`IsOpSuccess` réserve les opcodes 80, 98, 126-129, 131-134, 137-138, 141-142, 149-153 et 187-254 (`src/script/script.cpp:413-419`). Un script tapscript qui en contient un réussit sans condition (`src/script/interpreter.cpp:1860`).

Impact : c'est la voie que BIP-360 désigne pour de futurs opcodes de signature post-quantique. Redéfinir un `OP_SUCCESS` permet aussi de changer les limites de taille pour cet opcode.

---

## 3. Les obstacles mesurés

### 🟡 F9. La limite de 520 octets par élément bloque toutes les signatures post-quantiques

`MAX_SCRIPT_ELEMENT_SIZE = 520` (`src/script/script.h:34`) s'applique aux données poussées (`src/script/interpreter.cpp:457`) et à chaque élément de la pile témoin (`src/script/interpreter.cpp:1872-1874`).

| Schéma | Clé publique | Signature | Tient en 520 octets ? |
|---|---|---|---|
| Schnorr (BIP-340) | 32 | 64 | oui |
| FN-DSA-512 (Falcon, FIPS 206 encore en brouillon) | 897 | 666 | non, ni l'un ni l'autre |
| ML-DSA-44 (FIPS 204) | 1 312 | 2 420 | non |
| SLH-DSA-128s (FIPS 205) | 32 | 7 856 | la clé oui, la signature non |

Les tailles viennent de sources secondaires concordantes ; elles restent à confronter au texte des FIPS.

Impact : aucune signature post-quantique standardisée ne passe dans tapscript aujourd'hui. Il faut une nouvelle version de feuille ou un `OP_SUCCESS` redéfini, avec une limite relevée. Recoller des morceaux avec `OP_CAT` ne contourne rien : BIP-347 plafonne lui aussi le résultat à 520 octets (`.scratch/bips/bip-0347.mediawiki:31`).

### 🟡 F10. La policy est encore plus stricte que le consensus

Le relais limite les éléments de pile tapscript à 80 octets (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`, `src/policy/policy.h:58`, appliqué en `src/policy/policy.cpp:341`).

Impact : même après un soft fork, les règles de relais doivent être adaptées pour le nouveau type, sinon les transactions ne se propagent pas.

### 🟡 F11. Le budget de sigops tapscript, lui, ne gêne pas

Chaque signature vérifiée consomme 50 unités d'un budget égal à la taille du témoin plus 50 (`src/script/script.h:67-70`, `src/script/interpreter.cpp:369-375` et `:2004`). Une signature de plusieurs kilo-octets apporte largement son propre budget.

Point ouvert : ce ratio a été calibré pour le coût de vérification de Schnorr. Il faut mesurer le coût réel de vérification de chaque schéma avant de le réutiliser.

### 🟡 F12. La capacité des blocs chute fortement

Le bloc est limité à 4 000 000 unités de poids et un octet de témoin en coûte une (`src/consensus/consensus.h:15` pour `MAX_BLOCK_WEIGHT`, `:21` pour `WITNESS_SCALE_FACTOR = 4`). Estimation personnelle, entrées seules, 41 octets hors témoin par entrée, clé publique révélée dans le témoin :

| Schéma | Témoin par entrée | Entrées max par bloc | Par rapport à Schnorr |
|---|---|---|---|
| Schnorr, dépense par clé | 66 | ~17 400 | 1 |
| FN-DSA-512 | ~1 563 | ~2 300 | ÷ 7,5 |
| ML-DSA-44 | ~3 732 | ~1 030 | ÷ 17 |
| SLH-DSA-128s | ~7 888 | ~500 | ÷ 35 |

Impact : c'est le vrai coût de la transition. Sans changement du poids des témoins ni agrégation, le débit du réseau est divisé par un facteur de 7 à 35 selon le schéma.

---

## 4. Les propositions existantes

### 🟡 F13. BIP-360, Pay-to-Merkle-Root (P2MR)

Statut : brouillon, version 0.12.1, soft fork de consensus, non activé. Lu dans `.scratch/bips/bip-0360.mediawiki`.

- Sortie SegWit v2, adresses `bc1z`, dont le programme est la racine de Merkle de l'arbre de scripts. La dépense par clé disparaît.
- Protège contre l'exposition longue. Ne protège pas contre l'exposition courte : le BIP le dit lui-même et ne contient aucune signature post-quantique.
- Coût : un témoin P2MR de profondeur 1 fait 135 octets contre 66 pour une dépense P2TR par clé, soit 69 octets de plus. Il est 32 octets plus court qu'une dépense P2TR par script équivalente.
- Piège signalé par le BIP : un arbre de profondeur zéro est dépensable par n'importe qui.

Correspondance avec le code : c'est F6 appliqué, en réutilisant la branche tapscript existante sans `CheckTapTweak` (F3).

### 🟡 F14. BIP-361, migration et extinction des signatures historiques

Statut : brouillon, informatif. Lu dans `.scratch/bips/bip-0361.mediawiki`.

- Phase A, 160 000 blocs (environ 3 ans) après activation : on ne peut plus envoyer que vers des scripts post-quantiques.
- Phase B, 2 ans après la phase A : les dépenses ECDSA et Schnorr ne passent plus que par un protocole de sauvetage, fondé sur une preuve que l'attaquant quantique ne peut pas produire (par exemple la connaissance d'un parent BIP-32 durci).
- Les sorties P2PK n'ont pas de sauvetage connu, selon les auteurs.

C'est un choix politique autant que technique : geler les pièces non migrées ou les laisser voler.

### 🟡 F15. Le précalcul du sighash Taproot est câblé sur la version 1

`PrecomputedTransactionData::Init` ne prépare les hachages BIP-341 que si une sortie dépensée fait 34 octets et commence par `OP_1` (`src/script/interpreter.cpp:1424-1425` sur `master`). Une transaction qui ne dépense que des sorties v2 n'aurait donc aucune donnée de sighash Taproot, et toute signature Schnorr dans ses feuilles échouerait.

Impact : BIP-360 dit seulement que le message signé est « le même que BIP-342 ». Le texte ne mentionne pas ce précalcul ; une implémentation naïve qui ne touche que `VerifyWitnessProgram` serait fausse. Corrigé sur la branche `pq` en acceptant aussi `OP_2`.

### 🟡 F16. Les vecteurs « PQC » de BIP-360 utilisent un opcode qui réussit toujours

Dans `bip-0360/ref-impl/common/tests/data/p2mr_pqc_construction.json`, les feuilles sont de la forme `<32 octets> OP_SUBSTR`. `OP_SUBSTR` est l'opcode 127 (0x7f), l'un des `OP_SUCCESS` de F8. Les vecteurs ne testent que la construction de l'adresse, pas la dépense.

Impact : c'est un emplacement réservé, pas une signature. Tant qu'aucun soft fork ne redéfinit cet opcode, une sortie réelle construite ainsi serait dépensable par n'importe qui. À ne jamais utiliser sur le réseau principal.

### 🟡 F17. Les adresses `bc1z` s'encodent déjà, mais leur dépense n'est pas relayée

Le décodeur bech32m rend un `WitnessUnknown` pour toute version non définie (`src/key_io.cpp:200`), donc un portefeuille actuel peut déjà *envoyer* vers une adresse P2MR. En revanche `ValidateInputsStandardness` refuse toute dépense d'un `WITNESS_UNKNOWN` (`src/policy/policy.cpp:234-240`).

Impact : avant activation, des fonds envoyés vers `bc1z` sont dépensables par n'importe quel mineur, puisque le consensus les accepte sans condition (F6). Envoyer tôt est dangereux.

### 🟡 F18. Un arbre de profondeur zéro est un piège

BIP-360 impose que la dépense réussisse *sans exécuter le script* quand le bloc de contrôle ne contient que l'octet de contrôle. Implémenté tel quel sur la branche `pq`, avec un test où une feuille unique `OP_RETURN` est dépensable (résultat du build à venir).

Impact : un portefeuille qui migrerait un script P2TR à feuille unique vers P2MR sans ajouter un second nœud perdrait les fonds. Les règles de consensus ne peuvent pas refuser la *création* d'une telle sortie, car la sortie ne révèle pas la forme de l'arbre. La défense doit être dans le portefeuille et les descripteurs.

---

## 5. Pistes de travail

### 🔴 P1. Implémenter P2MR sur une branche du clone

Première étape la plus petite et la mieux spécifiée. Fichiers visés en F6. Les vecteurs de test du BIP sont dans `.scratch/bips/bip-0360`.

### 🔴 P2. Un opcode de signature par hachage

SLH-DSA ne repose que sur la sécurité des fonctions de hachage, hypothèse que Bitcoin fait déjà. Sa signature est la plus lourde (F12). Des variantes à paramètres réduits pour un nombre limité de signatures par clé sont discutées sur bitcoin-dev ; à lire avant de choisir.

### 🔴 P3. Un opcode de signature sur réseaux euclidiens

ML-DSA est standardisé et plus compact que SLH-DSA, mais repose sur des hypothèses plus récentes. FN-DSA est le plus compact, mais sa norme n'est pas finale et sa signature demande de l'arithmétique flottante délicate.

### 🔴 P4. Double signature pendant la transition

Exiger Schnorr *et* une signature post-quantique dans la même feuille : la sécurité tient tant que l'un des deux schémas tient. Coût : la somme des deux.

### 🔴 P5. Réduire le coût en espace

Trois directions à étudier : remise de poids spécifique aux signatures post-quantiques, agrégation de signatures entre entrées, engagement puis révélation en deux transactions.

### 🔴 P6. Fonctions de hachage

L'algorithme de Grover réduit la résistance à la préimage de moitié en bits. SHA-256 garde une marge. HASH160 (160 bits), utilisé par P2PKH, P2SH et P2WPKH, mérite un examen séparé, surtout pour les collisions sur les scripts multi-parties.

---

## Sources

- BIP-360 : https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- BIP-361 : https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
- Tailles des clés et signatures post-quantiques (source secondaire) : https://guptadeepak.com/post-quantum-key-and-signature-sizes/
- Comparaison ML-DSA et alternatives : https://blog.cloudflare.com/ml-dsa-will-have-to-do/
- État de FIPS 206 : https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/1HXzjlMUU6Y
