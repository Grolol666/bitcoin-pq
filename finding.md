# Bitcoin post-quantique : findings

Étude personnelle, indépendante de Bitcoin Core. Rien ici n'est une proposition officielle.

**Objectif de cette première phase** : trouver les failles. Les solutions viennent après.

**Code étudié** : `bitcoin/bitcoin` au commit `52562c9546dc` (4 décembre 2026), cloné dans `.scratch/bitcoin`. Les références `fichier:ligne` pointent vers ce commit.
**BIP lus** : `bitcoin/bips`, cloné dans `.scratch/bips` (BIP-360 v0.12.1, BIP-361).

## Légende

| Couleur | Sens |
|---|---|
| 🔴 rouge | Idée, théorie. Pas encore vérifiée dans le code. |
| 🟡 jaune | Impact étudié : le code concerné a été lu, les lignes sont citées. |
| 🟢 vert | Implémenté et en test. |
| 🔵 bleu | En route, et au-delà (intégré, publié, proposé). |

État au 4 décembre 2026 : aucune entrée 🟢 ni 🔵. Le code P2MR de la branche `pq` compile, mais ses tests n'ont pas encore passé.

## Le problème en deux phrases

Bitcoin autorise les dépenses avec deux signatures sur la courbe secp256k1, ECDSA et Schnorr. L'algorithme de Shor, sur un ordinateur quantique assez grand, retrouve la clé privée à partir de la clé publique : toute pièce dont la clé publique est visible devient volable.

Deux fenêtres d'attaque, reprises du vocabulaire de BIP-360 :

- **Exposition longue** : la clé publique est déjà sur la chaîne (P2PK, P2TR, adresses réutilisées). L'attaquant a tout son temps.
- **Exposition courte** : la clé publique n'apparaît qu'au moment de la dépense. L'attaquant doit casser la clé pendant que la transaction attend en mempool.

---

## 1. Récupération du code et inventaire cryptographique

### 🟡 I1. Le code est récupéré et versionné

- Source : `bitcoin/bitcoin`, cloné en entier dans `.scratch/bitcoin`, commit `52562c9546dc` du 4 décembre 2026.
- Fork public de travail : `Grolol666/bitcoin`, branche `pq`.
- Les BIP sont lus dans un clone de `bitcoin/bips` (`.scratch/bips`), pas de mémoire.

### 🟡 I2. Bitcoin ne chiffre pas les transactions

Point de départ à ne pas manquer : la sécurité des fonds ne repose sur aucun chiffrement. Elle repose sur des **signatures** (prouver qu'on a le droit de dépenser) et des **fonctions de hachage** (engager des données, chaîner les blocs). Le chiffrement et le déchiffrement n'apparaissent qu'à deux endroits, tous deux hors consensus : le portefeuille (I3) et le transport réseau (I4).

### 🟡 I3. Chiffrement du portefeuille : AES-256-CBC, clé dérivée par SHA-512

- Chiffrement et déchiffrement : `AES256CBCEncrypt` et `AES256CBCDecrypt` (`src/wallet/crypter.cpp:85` et `:102`), implémentés dans `src/crypto/aes.h` au-dessus de `ctaes`.
- Dérivation de la clé depuis la phrase de passe : SHA-512 itéré, `BytesToKeySHA512AES` (`src/wallet/crypter.cpp:15-49`), 25 000 tours par défaut (`src/wallet/crypter.h:48`), sel de 8 octets, clé de 32 octets (`src/wallet/crypter.h:14-15`).

Face au quantique : mécanisme entièrement symétrique. L'algorithme de Grover ramène AES-256 à environ 128 bits de sécurité, ce qui reste hors de portée. Le maillon faible est la phrase de passe, aujourd'hui comme demain. Pas de changement nécessaire à ce titre.

À noter : ce chiffrement protège les clés privées *au repos*. Il ne protège pas les clés publiques, qu'un portefeuille stocke en clair et qui suffisent à un attaquant quantique.

### 🟡 I4. Chiffrement du réseau pair à pair (BIP-324) : l'échange de clés est vulnérable

- Échange de clés : Diffie-Hellman sur secp256k1 encodé en ElligatorSwift, `secp256k1_ellswift_xdh` (`src/key.cpp:336-342`).
- Dérivation des clés de session : HKDF-HMAC-SHA256 (`src/bip324.cpp:45`).
- Chiffrement authentifié des messages : ChaCha20-Poly1305 avec renouvellement de clé (`FSChaCha20Poly1305`, `src/bip324.h:35-36`, code dans `src/crypto/chacha20poly1305.h`).

Face au quantique : ChaCha20-Poly1305 et HKDF tiennent. L'échange de clés, lui, tombe sous l'algorithme de Shor : un attaquant qui enregistre le trafic aujourd'hui pourra le déchiffrer plus tard. Cela touche la confidentialité (qui parle à qui, quelles transactions partent d'où), pas la validité des fonds. Une solution serait un échange hybride avec un mécanisme post-quantique comme ML-KEM ; à étudier, priorité basse. Remplace l'hypothèse F4.

### 🟡 I5. Signatures : tout repose sur secp256k1

| Usage | Appel | Emplacement |
|---|---|---|
| ECDSA, vérification | `secp256k1_ecdsa_verify` | `src/pubkey.cpp:297` |
| Schnorr BIP-340, vérification | `secp256k1_schnorrsig_verify` | `src/pubkey.cpp:241` |
| Engagement Taproot | `secp256k1_xonly_pubkey_tweak_add_check` | `src/pubkey.cpp:262` |
| Récupération de clé (messages signés) | `secp256k1_ecdsa_recover` | `src/pubkey.cpp:310`, `src/key.cpp:267` |
| MuSig2 (signature agrégée) | `secp256k1_musig_*` | `src/musig.cpp` |
| Dérivation BIP-32 | HMAC-SHA512 puis addition sur la courbe | `src/hash.cpp:75`, `src/key.cpp:386` |

Modules compilés dans `src/secp256k1/src/modules` : `ecdh`, `ellswift`, `extrakeys`, `musig`, `recovery`, `schnorrsig`, `silentpayments`.

Face au quantique : tout ce tableau tombe sous l'algorithme de Shor. C'est le cœur du problème, détaillé à partir de la section 2.

### 🟡 I6. Fonctions de hachage et autres outils

| Outil | Rôle | Emplacement | Face au quantique |
|---|---|---|---|
| SHA-256 double | identifiants de transactions et de blocs, arbre de Merkle, preuve de travail | `src/hash.h:32`, `src/consensus/merkle.cpp:51`, `src/pow.cpp:140` | tient (Grover : préimage à ~128 bits) |
| SHA-256 étiqueté | sighash et arbres Taproot | `src/script/interpreter.cpp` | tient |
| HASH160 (RIPEMD-160 de SHA-256) | adresses P2PKH, P2SH, P2WPKH | `src/hash.h:57-67` | à examiner, 160 bits seulement (voir P6) |
| SHA-1, RIPEMD-160 | opcodes historiques `OP_SHA1`, `OP_RIPEMD160` | `src/script/interpreter.cpp:1042` | SHA-1 est déjà cassé en collision, sans quantique |
| SHA-512 | BIP-32, dérivation de la clé du portefeuille | `src/hash.cpp:75`, `src/wallet/crypter.cpp:26` | tient |
| SHA3-256 | somme de contrôle des adresses Tor v3 | `src/netaddress.cpp:198` | sans enjeu de sécurité |
| HMAC-SHA256 | authentification RPC et contrôle Tor | `src/httprpc.cpp:75`, `src/torcontrol.cpp:608` | tient |
| SipHash | tables de hachage, identifiants courts des blocs compacts, filtres | `src/coins.h:241`, `src/blockencodings.h:91`, `src/blockfilter.cpp:28` | hors sujet : protection contre les collisions provoquées, pas un outil cryptographique fort |
| MuHash3072 | empreinte de l'ensemble des UTXO | `src/kernel/coinstats.cpp:164`, `src/index/coinstatsindex.h:35` | 🔴 à étudier : sa sécurité s'appuie sur un problème de type logarithme discret |
| ChaCha20 | générateur aléatoire interne | `src/crypto/chacha20.h` | tient |

### 🔴 I7. Preuve de travail et Grover

Grover donne en théorie une accélération quadratique sur la recherche d'un bloc. Ce n'est pas un vol de fonds mais un déséquilibre possible entre mineurs. Non étudié dans le code ; à chiffrer avant d'en dire plus.

### Bilan : les failles face au quantique, par gravité

La première étape de l'étude est de trouver les failles ; les solutions viennent ensuite. Classement actuel :

| Rang | Faille | Conséquence | Constat |
|---|---|---|---|
| 1 | Clés publiques déjà visibles sur la chaîne (P2PK, P2TR, adresses réutilisées) | vol des fonds, sans limite de temps pour l'attaquant | I5, F2 |
| 2 | Clé publique révélée au moment de la dépense, pour tous les types de sortie | vol pendant l'attente en mempool | I5, F1 |
| 3 | Aucun moyen de retirer la clé d'une sortie Taproot existante | migration forcée vers un nouveau type de sortie | F3 |
| 4 | Aucune signature post-quantique ne tient dans un script (520 octets) | pas de solution déployable sans soft fork | F9 |
| 5 | Sorties Taproot « script seul » fondées sur un point sans logarithme discret connu | la dépense par clé redevient possible | F19 |
| 6 | Dérivation BIP-32 et clés publiques étendues (xpub) | une xpub exposée livre toutes les clés filles | I5, F5 |
| 7 | Fuites de clés hors chaîne : messages signés, PSBT, fichier de portefeuille chiffré | des fonds « hachés » passent en exposition longue sans trace | F20, F21, F22 |
| 8 | Échange de clés du transport BIP-324 | perte de confidentialité du trafic enregistré | I4 |
| 9 | HASH160 à 160 bits, MuHash3072 | à évaluer | I6 |

Solide en l'état : le chiffrement du portefeuille (I3), SHA-256, SHA-512, ChaCha20-Poly1305.

Failles de spécification trouvées en codant, distinctes du quantique lui-même : F15 (précalcul du sighash oublié par BIP-360), F16 (vecteurs « PQC » dépensables par tous), F17 (fonds envoyés vers `bc1z` avant activation), F18 (arbre de profondeur zéro).

---

## 2. Où vit la cryptographie vulnérable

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

Le transport BIP-324 est maintenant étudié en I4. Restent à lire : `ecdh` hors transport, `musig` et `silentpayments`.

### 🟡 F5. Le wallet dérive ses clés par arithmétique sur la courbe

La dérivation BIP-32 non durcie est une addition sur la courbe : `secp256k1_ec_pubkey_tweak_add` côté public (`src/pubkey.cpp:341-355`), `secp256k1_ec_seckey_tweak_add` côté privé (`src/key.cpp:294-308`). Les descripteurs s'appuient dessus (`BIP32PubkeyProvider`, `src/script/descriptor.cpp:452-535`).

Impact : une clé publique étendue (xpub) cassée par Shor donne la clé privée étendue, donc toutes les clés filles non durcies. Les schémas post-quantiques n'ont pas d'équivalent direct de la dérivation publique : les portefeuilles en lecture seule et les multisignatures à base de xpub n'ont pas de remplaçant immédiat.

### 🟡 F19. Les sorties Taproot « script seul » ne sont pas protégées

Pour interdire la dépense par clé, BIP-341 recommande d'utiliser comme clé interne un point dont personne ne connaît le logarithme discret, `NUMS_H` (`src/pubkey.cpp:189-195`). Cette garantie est une hypothèse de logarithme discret.

Impact : un ordinateur quantique calcule directement la clé privée de la clé de sortie, quelle que soit la clé interne. Les sorties Taproot conçues pour n'être dépensables que par script (coffres, contrats) redeviennent dépensables par clé. C'est un cas particulier de F2, mais il casse une propriété que leurs auteurs croyaient acquise.

### 🟡 F20. Signer un message révèle la clé publique

`signmessage` produit une signature ECDSA récupérable (`CKey::SignCompact`, `src/key.cpp:251`), et la vérification retrouve la clé publique à partir de la signature (`CPubKey::RecoverCompact`, `src/pubkey.cpp:300`, appelé en `src/common/signmessage.cpp:49`).

Impact : toute preuve de propriété d'adresse publiée hors chaîne expose la clé d'une adresse pourtant hachée. Les fonds passent en exposition longue sans qu'aucune transaction ne le montre.

### 🟡 F21. Le portefeuille chiffré laisse les clés publiques en clair

Lors du chiffrement, seule la clé privée est chiffrée ; la clé publique est écrite à côté en clair (`WriteCryptedDescriptorKey(GetID(), pubkey, crypted_secret)`, `src/wallet/scriptpubkeyman.cpp:1012-1020`). Les descripteurs, avec leurs xpub, sont eux aussi stockés en clair (`WriteDescriptor`, `src/wallet/scriptpubkeyman.cpp:874`).

Impact : aujourd'hui, un fichier de portefeuille chiffré volé ne livre que la vie privée. Face au quantique, il livre les fonds, sans la phrase de passe (voir I3 et F5).

### 🟡 F22. PSBT transporte les clés publiques et les xpub

Le format prévoit des champs pour les xpub globales, les chemins de dérivation et la clé interne Taproot (`PSBT_GLOBAL_XPUB`, `PSBT_IN_BIP32_DERIVATION`, `PSBT_IN_TAP_INTERNAL_KEY`, `src/psbt.h:37`, `:53`, `:69`).

Impact : chaque PSBT échangé avec un cosignataire, un coordinateur ou un service est une fuite de clés avant toute diffusion de la transaction.

### 🟡 F23. Types de sortie : quand la clé publique devient visible

Classement tiré de `Solver` (`src/script/solver.cpp:140-204`) :

| Type de sortie | Clé visible | Exposition |
|---|---|---|
| P2PK | dès la création | longue |
| Multisig nu | dès la création | longue |
| P2TR | dès la création (le programme est la clé) | longue |
| P2PKH, P2WPKH | à la dépense | courte, longue si l'adresse est réutilisée |
| P2SH, P2WSH | à la dépense (clés dans le script révélé) | courte, longue si réutilisée |
| P2MR (BIP-360) | à la dépense | courte |

Point rassurant : le portefeuille de Bitcoin Core crée par défaut des adresses P2WPKH (`DEFAULT_ADDRESS_TYPE{OutputType::BECH32}`, `src/wallet/wallet.h:156`). Point faible : l'évitement de la réutilisation d'adresse est une option (`WALLET_FLAG_AVOID_REUSE`, `src/wallet/receive.cpp:248`), pas un défaut.

### 🟡 F24. Signet : les blocs sont autorisés par signature

Sur signet, la validité d'un bloc dépend d'une signature contre un script de défi (`-signetchallenge`, `src/chainparams.cpp:105`).

Impact : un attaquant quantique peut forger des blocs signet. Réseau de test uniquement, sans valeur en jeu ; à noter pour mémoire.

---

## 3. Les points d'extension déjà prévus dans le code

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

## 4. Les obstacles mesurés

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

## 5. Les propositions existantes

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

## 6. Algorithmes actuels contre algorithmes post-quantiques

Tailles en octets. Les temps de vérification viennent d'une seule étude sur une seule machine (arXiv 2611.34229) : ils donnent un ordre de grandeur, pas une mesure de référence.

### 🟡 A1. Tableau comparatif

| Schéma | Statut (décembre 2026) | Clé publique | Signature | Vérification | Hypothèse de sécurité |
|---|---|---|---|---|---|
| ECDSA secp256k1 | en service | 33 | ~71 | ~33 µs | logarithme discret, cassé par Shor |
| Schnorr BIP-340 | en service | 32 | 64 | non mesuré dans l'étude | idem |
| ML-DSA-44 | norme finale, FIPS 204 | 1 312 | 2 420 | ~46 µs | réseaux euclidiens |
| SLH-DSA-128s | norme finale, FIPS 205 | 32 | 7 856 | ~300 µs | fonctions de hachage seules |
| FN-DSA-512 (Falcon) | FIPS 206 non publié, sans date confirmée | 897 | 666 | ~30 µs | réseaux euclidiens ; signature à arithmétique flottante |
| SHRINCS | brouillon sur bitcoin-dev (26 août 2026) | à confirmer | 324 à 5 777 selon le mode et la source | non trouvé | fonctions de hachage seules, avec état à conserver |
| SQIsign | candidat NIST, 3ᵉ tour | plus petite somme clé + signature des candidats | | lente | isogénies, hypothèse jeune |

### 🟡 A2. Ce que la comparaison montre

- **La vitesse de vérification n'est pas l'obstacle.** ML-DSA et FN-DSA vérifient dans le même ordre de grandeur qu'ECDSA. Seul SLH-DSA est nettement plus lent, d'un facteur proche de 10.
- **L'obstacle est la taille** : de 10 fois (FN-DSA) à plus de 120 fois (SLH-DSA-128s) celle d'une signature Schnorr. Voir F9 et F12.
- **Le terrain bouge encore.** Neuf candidats sont entrés au 3ᵉ tour du NIST en mai 2026 (FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV) ; HAWK, à base de réseaux, a été retiré en 2026 après une attaque. Plusieurs schémas multivariés ont été attaqués au 2ᵉ tour.
- **Le hachage seul est l'hypothèse la plus conservatrice**, puisque Bitcoin la fait déjà pour tout le reste. C'est la voie de SLH-DSA et de SHRINCS.

### 🔴 A3. Risques propres à chaque famille, à vérifier

- **Schémas à état (SHRINCS en mode compact)** : réutiliser une clé à usage unique casse la sécurité. Une sauvegarde restaurée ou deux appareils partageant une graine suffisent. Risque opérationnel majeur pour un portefeuille.
- **FN-DSA** : la signature repose sur un échantillonnage gaussien en virgule flottante, difficile à rendre constant en temps et identique entre matériels. La vérification, seule à entrer dans le consensus, est en arithmétique entière.
- **Réseaux euclidiens en général** : hypothèses plus récentes que le hachage ; le retrait de HAWK rappelle que la marge est moins bien connue.

### Incertitudes de cette section

- Les tailles de SHRINCS divergent selon les sources. Il faut lire le brouillon lui-même.
- Les jeux de paramètres réduits de SLH-DSA (moins de signatures par clé, signatures plus courtes) n'ont pas été retrouvés.
- Aucun temps de vérification n'a été mesuré par nous. Une mesure sur une même machine, avec libsecp256k1 d'un côté et une bibliothèque post-quantique de l'autre, reste à faire.

---

## 7. Pistes de travail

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
- FIPS 206, suivi de statut : https://fieldguide.lamarrlabs.com/FIPS-206-(FN-DSA)
- NIST, candidats au 3ᵉ tour des signatures additionnelles : https://postquantum.com/security-pqc/nist-third-round-pqc-signatures/
- 3ᵉ tour et retrait de HAWK : https://quantumsequrity.com/blog/nist-signature-onramp
- Blockstream, OP_CHECKSHRINCS : https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin/
- SHRINCS, analyse : https://postquantum.com/security-pqc/shrincs-op-checkshrincs-bitcoin-pqc/
- Mesures de vérification et de taille pour blockchains : https://arxiv.org/pdf/2611.34229
- Signatures post-quantiques spécifiques aux blockchains : https://arxiv.org/pdf/2609.24689
