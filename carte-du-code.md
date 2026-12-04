# Carte du code : où sont les algorithmes, et où modifier

Ce document répond à deux questions pour chaque mécanisme cryptographique de Bitcoin Core : **où est-il dans le code**, et **que faudrait-il modifier** pour le rendre résistant au quantique.

Étude personnelle, indépendante de Bitcoin Core. Les constats détaillés et leurs preuves sont dans [`finding.md`](finding.md) ; les renvois F1, I3, etc. y pointent.

**Version du code** : `bitcoin/bitcoin`, commit `52562c9546dc` (4 décembre 2026). Toutes les références `fichier:ligne` sont relatives à ce commit et se décalent dès que le fichier change.

**Statut des modifications** :

| Marque | Sens |
|---|---|
| ✅ fait | Codé sur la branche [`pq`](https://github.com/Grolol666/bitcoin/tree/pq) du fork, tests unitaires verts. |
| 📋 à faire | Modification identifiée, emplacement vérifié dans le code, rien d'écrit. |
| ❓ ouvert | Pas de solution connue ou choix non tranché. |
| ➖ rien | Solide face au quantique, pas de modification nécessaire. |

Tout ce qui est marqué 📋 ou ❓ est une proposition de travail, pas une conception validée.

---

## Vue d'ensemble

| Couche | Fichiers principaux | Vulnérable ? | Ampleur du changement |
|---|---|---|---|
| 1. Primitives de signature | `src/pubkey.cpp`, `src/key.cpp`, `src/secp256k1/` | oui, entièrement | nouvelle bibliothèque à intégrer |
| 2. Interpréteur de scripts (consensus) | `src/script/interpreter.cpp`, `src/script/script.h` | oui | soft fork |
| 3. Types de sortie et adresses | `src/script/solver.cpp`, `src/addresstype.h`, `src/key_io.cpp` | oui | nouveau type de sortie |
| 4. Limites de taille | `src/script/script.h`, `src/consensus/consensus.h`, `src/policy/policy.h` | bloquant | soft fork et règles de relais |
| 5. Règles de relais (policy) | `src/policy/policy.cpp`, `src/validation.cpp` | à adapter | pas de fork |
| 6. Signature côté portefeuille | `src/script/sign.cpp`, `src/wallet/` | oui | lourd |
| 7. Dérivation de clés et descripteurs | `src/key.cpp`, `src/script/descriptor.cpp` | oui | pas d'équivalent direct |
| 8. PSBT | `src/psbt.h` | fuite de clés | nouveaux champs |
| 9. Chiffrement du portefeuille | `src/wallet/crypter.cpp` | non pour l'algorithme | stockage à revoir |
| 10. Transport réseau chiffré | `src/bip324.cpp`, `src/net.cpp` | échange de clés seulement | hors consensus |
| 11. Fonctions de hachage | `src/crypto/`, `src/hash.h` | non, sauf points à surveiller | aucune pour l'instant |

---

## 1. Primitives de signature

Le point le plus étroit du code : tout passe par quelques appels à libsecp256k1.

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Vérification ECDSA | `CPubKey::Verify`, `src/pubkey.cpp:283-297` | Rien à retirer : reste nécessaire pour les sorties existantes. Ajouter à côté une classe de clé publique post-quantique avec sa propre vérification. | 📋 |
| Vérification Schnorr | `XOnlyPubKey::VerifySchnorr`, `src/pubkey.cpp:236-241` | Idem. | 📋 |
| Engagement Taproot | `XOnlyPubKey::CheckTapTweak`, `src/pubkey.cpp:257-262` | Non modifiable : c'est une opération sur la courbe. Contourné par un nouveau type de sortie (section 3). | ✅ contourné par P2MR |
| Signature ECDSA | `CKey::Sign`, `src/key.cpp:210-231` | Ajouter une clé privée post-quantique et sa fonction de signature. | 📋 |
| Signature Schnorr | `CKey::SignSchnorr`, `src/key.cpp:274` | Idem. | 📋 |
| Signature récupérable (messages signés) | `CKey::SignCompact`, `src/key.cpp:251` ; `CPubKey::RecoverCompact`, `src/pubkey.cpp:300` | Nouveau format de message signé qui ne révèle pas la clé, par exemple BIP-322 adapté. Voir F20. | ❓ |
| Tailles de clés et de signatures codées en dur | `CPubKey::SIZE = 65`, `COMPRESSED_SIZE = 33`, `SIGNATURE_SIZE = 72`, `src/pubkey.h:48-51` | Ces constantes supposent secp256k1 partout. Un type de clé distinct évite d'y toucher. | 📋 |
| Bibliothèque de courbe | `src/secp256k1/` (modules `ecdh`, `ellswift`, `extrakeys`, `musig`, `recovery`, `schnorrsig`, `silentpayments`) | Ne pas modifier. Ajouter une bibliothèque post-quantique séparée, auditée, en temps constant, dans `src/crypto/` ou en sous-arbre. | ❓ choix du schéma |
| Cache de signatures | `ComputeEntryECDSA`, `ComputeEntrySchnorr`, `src/script/sigcache.cpp:39-79` | Ajouter une entrée pour le nouveau schéma, sinon chaque signature est vérifiée deux fois (mempool puis bloc). | 📋 |

**Choix à faire avant d'écrire du code** : quel schéma. Voir la section 6 de `finding.md` (tableau comparatif). La piste la plus conservatrice est une signature fondée sur le hachage.

---

## 2. Interpréteur de scripts

C'est ici que se joue le consensus. Fichier central : `src/script/interpreter.cpp`.

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Aiguillage par version de témoin | `VerifyWitnessProgram`, `:1931-2022` | Ajouter une branche pour la version 2 (P2MR, BIP-360). | ✅ |
| Dépense Taproot par clé | `:1983-1988` | Ne pas modifier pour les sorties existantes. P2MR n'a pas de dépense par clé. Une extinction ultérieure relève de BIP-361. | ✅ pour P2MR, ❓ pour l'existant |
| Racine de Merkle de l'arbre de scripts | `ComputeTaprootMerkleRoot`, `:1902-1915` | Variante avec un bloc de contrôle sans clé interne : `ComputeP2MRMerkleRoot`. | ✅ |
| Précalcul du sighash Taproot | `PrecomputedTransactionData::Init`, `:1424-1425` | Accepter aussi `OP_2`, sinon aucune signature ne peut être vérifiée dans une dépense P2MR. Voir F15. | ✅ |
| `OP_CHECKSIG` en tapscript | `EvalChecksigTapscript`, `:357-395` | Point d'extension prévu : toute clé de taille autre que 32 octets réussit aujourd'hui (`:383-392`). Y brancher un type de clé post-quantique. Limite : une clé SLH-DSA fait aussi 32 octets, la taille seule ne suffit pas. Voir F7. | 📋 |
| `OP_CHECKSIG` avant tapscript | `EvalChecksigPreTapscript`, `:331-355` | Ne pas modifier : aucun point d'extension, et ces scripts ne peuvent pas évoluer en soft fork. | ➖ figé |
| `OP_CHECKSIGADD`, `OP_CHECKMULTISIG` | `:1090`, `:1111` | `OP_CHECKSIGADD` suit `EvalChecksig` et héritera de l'extension. `OP_CHECKMULTISIG` reste historique. | 📋 |
| Opcodes libres | `IsOpSuccess`, `src/script/script.cpp:413-419` ; traitement en `:1860` | Redéfinir un `OP_SUCCESS` en opcode de signature post-quantique avec ses propres limites de taille. Voir F8. | 📋 |
| Budget de vérification par signature | `:369-375`, `:2004` ; constantes en `src/script/script.h:67-70` | Recalibrer : 50 unités par signature a été fixé pour le coût de Schnorr. Mesurer le coût réel du schéma retenu. Voir F11. | ❓ mesure à faire |
| Message signé (sighash) | `SignatureHashSchnorr`, `:1489` | Réutilisable tel quel : c'est du hachage. Vérifier seulement l'étiquette de domaine pour le nouveau schéma. | 📋 |
| Drapeaux de vérification | `src/script/interpreter.h:135-151` ; noms en `interpreter.cpp:2194-2216` | Un drapeau par règle nouvelle. `SCRIPT_VERIFY_P2MR` ajouté. | ✅ |
| Codes d'erreur | `src/script/script_error.h`, `src/script/script_error.cpp` | `SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE` ajouté. | ✅ |

---

## 3. Types de sortie et adresses

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Classement des sorties | `Solver`, `src/script/solver.cpp:140-204` ; `TxoutType`, `src/script/solver.h:22-34` | Ajouter un type pour le témoin v2 de 32 octets. Aujourd'hui il tombe dans `WITNESS_UNKNOWN`. | 📋 |
| Destinations | `CTxDestination`, `src/addresstype.h:142` ; conversions en `src/addresstype.cpp:83-161` | Ajouter une destination P2MR, ou la laisser en `WitnessUnknown` dans un premier temps. | 📋 |
| Encodage et décodage d'adresse | `src/key_io.cpp:24-79` (encodage), `:86-200` (décodage) | Rien d'obligatoire : bech32m gère déjà la version 2, d'où les adresses `bc1z`. Voir F17. | ➖ |
| Limite de longueur bech32 | `CharLimit`, `src/bech32.h:40` | À vérifier seulement si une adresse devait contenir une clé publique post-quantique entière. Avec un engagement de 32 octets, pas de changement. | ➖ |
| Types d'adresse du portefeuille | `OutputType`, `src/outputtype.h:18` ; `src/outputtype.cpp` | Ajouter un type de sortie P2MR. | 📋 |
| Tous les endroits qui énumèrent les types | `src/rpc/rawtransaction.cpp:531-575`, `src/rpc/util.cpp:56`, `src/script/sign.cpp:662-724`, `src/wallet/scriptpubkeyman.cpp:98`, `src/wallet/spend.cpp:249` | Chaque `switch` sur `TxoutType` doit recevoir le nouveau cas. | 📋 |

---

## 4. Limites de taille

C'est l'obstacle principal : aucune signature post-quantique standardisée ne tient dans les limites actuelles.

| Limite | Valeur | Où | Que modifier | Statut |
|---|---|---|---|---|
| Taille d'un élément de script | 520 octets | `MAX_SCRIPT_ELEMENT_SIZE`, `src/script/script.h:34` ; appliquée en `interpreter.cpp:457` et `:1872-1874` | La relever pour une nouvelle version de feuille ou un nouvel opcode seulement, jamais globalement. Voir F9. | 📋 |
| Taille d'un élément au relais | 80 octets | `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`, `src/policy/policy.h:58` ; appliquée en `policy.cpp:341` | Exception pour les signatures et clés post-quantiques. Voir F10. | 📋 |
| Poids d'un bloc | 4 000 000 | `MAX_BLOCK_WEIGHT`, `src/consensus/consensus.h:15` | Ne pas toucher : ce serait un hard fork. La question est plutôt le coût en poids d'un octet de signature. Voir F12. | ❓ |
| Facteur de remise du témoin | 4 | `WITNESS_SCALE_FACTOR`, `src/consensus/consensus.h:21` | Une remise spécifique aux signatures post-quantiques est une piste, avec un risque d'abus pour stocker des données. | ❓ |
| Poids d'une transaction au relais | 400 000 | `MAX_STANDARD_TX_WEIGHT`, `src/policy/policy.h:38` | Avec ML-DSA, une centaine d'entrées suffit à l'atteindre. À réévaluer selon le schéma. | ❓ |
| Opérations de signature par bloc | 80 000 | `MAX_BLOCK_SIGOPS_COST`, `src/consensus/consensus.h:17` ; comptage en `src/consensus/tx_verify.cpp:118-149` | Tapscript n'utilise pas ce compteur mais le budget de la section 2. À confirmer pour le nouvel opcode. | 📋 |

---

## 5. Règles de relais et activation

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Refus des dépenses de témoin inconnu | `ValidateInputsStandardness`, `src/policy/policy.cpp:214-263` (refus en `:234-240`) | Autoriser les dépenses P2MR une fois le déploiement actif. | 📋 |
| Limites de relais par type de témoin | `IsWitnessStandard`, `src/policy/policy.cpp:265-351` | Ajouter le cas P2MR, calqué sur le cas Taproot (`:324-351`). | 📋 |
| Drapeaux de relais | `STANDARD_SCRIPT_VERIFY_FLAGS`, `src/policy/policy.h:112-125` | Ajouter `SCRIPT_VERIFY_P2MR` après activation. | 📋 |
| Drapeaux de consensus par bloc | `GetBlockScriptFlags`, `src/validation.cpp:2316-2361` ; `GetAllConsensusScriptFlags`, `:2305-2314` | Lier `SCRIPT_VERIFY_P2MR` à un déploiement. | 📋 |
| Déploiements | `src/consensus/params.h:26-44` ; paramètres par réseau en `src/kernel/chainparams.cpp` (principal `:108`, regtest `:587`) | Ajouter un déploiement, actif sur regtest seulement pour l'étude. Ne pas toucher aux paramètres du réseau principal. | 📋 |
| Seuil de poussière | `GetDustThreshold`, `src/policy/policy.cpp:27` | Le calcul suppose le coût de dépense d'une entrée. Une entrée post-quantique coûte bien plus : à recalculer. | 📋 |

C'est la prochaine étape de code proposée.

---

## 6. Signature côté portefeuille

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Création de signature ECDSA | `MutableTransactionSignatureCreator::CreateSig`, `src/script/sign.cpp:54` | Ajouter une méthode de création pour le nouveau schéma. | 📋 |
| Création de signature Schnorr | `CreateSchnorrSig`, `src/script/sign.cpp:108` | Idem. | 📋 |
| Signature Taproot | `SignTaproot`, `src/script/sign.cpp:563` ; par script en `:550` et `:381` | Écrire l'équivalent pour P2MR : pas de dépense par clé, bloc de contrôle sans clé interne. | 📋 |
| Aiguillage par type de sortie | `SignStep`, `src/script/sign.cpp:649-748` | Ajouter le cas P2MR. | 📋 |
| Estimation de taille avant signature | `DummySignatureCreator`, `src/script/sign.cpp:961-1009` ; `CalculateMaximumSignedInputSize`, `src/wallet/spend.cpp:93-106` | Les signatures factices supposent 72 octets. Faux pour le post-quantique : les frais seraient sous-estimés d'un facteur 10 à 100. | 📋 |
| Construction de l'arbre de scripts | `TaprootBuilder`, `src/script/signingprovider.cpp:382-634` | Variante sans clé interne ni ajustement. Refuser les arbres de profondeur zéro. Voir F18. | 📋 |
| MuSig2 | `src/musig.cpp:57-254` ; `CreateMuSig2PartialSig`, `src/script/sign.cpp:151` | Pas d'équivalent post-quantique compact connu. Les multisignatures redeviennent des listes de signatures. | ❓ |
| Paiements silencieux | `src/common/bip352.cpp` | Reposent sur un Diffie-Hellman sur la courbe. Pas d'équivalent direct. | ❓ |
| Évitement de la réutilisation d'adresse | `WALLET_FLAG_AVOID_REUSE`, `src/wallet/receive.cpp:248` | Le rendre actif par défaut réduit l'exposition longue sans attendre de fork. Voir F23. | 📋 |

---

## 7. Dérivation de clés et descripteurs

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Dérivation BIP-32 privée | `CKey::Derive`, `src/key.cpp:294-308` ; `CExtKey::Derive`, `:361` | La dérivation durcie (par HMAC-SHA512) reste utilisable pour produire des graines de clés post-quantiques. | 📋 |
| Dérivation BIP-32 publique | `CPubKey::Derive`, `src/pubkey.cpp:341-355` ; `CExtPubKey::Derive`, `:385` | Pas d'équivalent : les schémas post-quantiques n'ont pas d'addition de clés. Les portefeuilles en lecture seule à base de xpub n'ont pas de remplaçant direct. Voir F5. | ❓ |
| Graine maîtresse | `CExtKey::SetSeed`, `src/key.cpp:386` | Réutilisable : HMAC-SHA512. | ➖ |
| Fournisseurs de clés des descripteurs | `ConstPubkeyProvider` `src/script/descriptor.cpp:381`, `BIP32PubkeyProvider` `:452`, `MuSigPubkeyProvider` `:666` | Nouveau fournisseur de clé post-quantique, sans dérivation publique. | 📋 |
| Descripteurs de sortie | `TRDescriptor` `:1561`, `RawTRDescriptor` `:1819`, `MiniscriptDescriptor` `:1736` ; analyse en `ParseScript` `:2402` ; inférence en `InferScript` `:2841` | Nouveau descripteur pour P2MR, par exemple `mr(...)`. BIP-360 ne le spécifie pas. | 📋 |
| Miniscript | `src/script/miniscript.h` (limites en `:282-292`) | Nouveaux fragments pour les clés post-quantiques ; les bornes de taille de satisfaction sont à recalculer. | 📋 |
| Création des descripteurs du portefeuille | `CWallet::SetupDescriptorScriptPubKeyMans`, `src/wallet/wallet.cpp:3350` | Ajouter le descripteur P2MR à la création. | 📋 |

---

## 8. PSBT

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Signatures partielles | `PSBT_IN_PARTIAL_SIG`, `PSBT_IN_TAP_KEY_SIG`, `PSBT_IN_TAP_SCRIPT_SIG`, `src/psbt.h:49`, `:65-66` | Nouveaux champs pour les signatures post-quantiques. | 📋 |
| Clés et chemins transportés | `PSBT_GLOBAL_XPUB` `:37`, `PSBT_IN_BIP32_DERIVATION` `:53`, `PSBT_IN_TAP_INTERNAL_KEY` `:69` | Chaque PSBT partagé expose des clés. Limiter ce qui est transporté, ou chiffrer l'échange. Voir F22. | ❓ |

---

## 9. Chiffrement du portefeuille

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Chiffrement AES-256-CBC | `CCrypter::Encrypt` `src/wallet/crypter.cpp:85`, `Decrypt` `:102` ; code AES en `src/crypto/aes.h` | Rien : symétrique, 256 bits. Voir I3. | ➖ |
| Dérivation de la clé depuis la phrase de passe | `BytesToKeySHA512AES`, `src/wallet/crypter.cpp:15-49` ; 25 000 tours, `src/wallet/crypter.h:48` | Rien pour le quantique. | ➖ |
| Clés publiques stockées en clair | `WriteCryptedDescriptorKey`, `src/wallet/scriptpubkeyman.cpp:1012-1020` ; `WriteDescriptor`, `:874` | Chiffrer aussi les clés publiques et les descripteurs, ou tout le fichier. Aujourd'hui un portefeuille chiffré volé livre les clés publiques. Voir F21. | 📋 |

---

## 10. Transport réseau chiffré (BIP-324)

Hors consensus : une modification ici ne demande aucun fork, seulement une négociation entre pairs.

| Mécanisme | Où | Que modifier | Statut |
|---|---|---|---|
| Échange de clés | `CKey::EllSwiftCreate`, `src/key.cpp:313` ; `ComputeBIP324ECDHSecret`, `:329-342` | Échange hybride : conserver le Diffie-Hellman actuel et y ajouter un mécanisme post-quantique comme ML-KEM. Voir I4. | 📋 |
| Dérivation des clés de session | `BIP324Cipher::Initialize`, `src/bip324.cpp:34-45` | Mélanger les deux secrets dans le HKDF existant. | 📋 |
| Chiffrement des messages | `FSChaCha20Poly1305`, `src/bip324.h:35-36` ; `src/crypto/chacha20poly1305.h` | Rien. | ➖ |
| Poignée de main | `V2Transport`, `src/net.cpp:1040` ; `ProcessReceivedKeyBytes`, `:1142` | Les tailles de la poignée de main sont fixes (64 octets de clé). Une clé publique ML-KEM fait de l'ordre de 800 à 1 600 octets selon le niveau (chiffres à confirmer dans FIPS 203) : nouvelle version de transport. | 📋 |

---

## 11. Fonctions de hachage

| Outil | Où | Que modifier | Statut |
|---|---|---|---|
| SHA-256 double | `CHash256`, `src/hash.h:32` ; arbre de Merkle `src/consensus/merkle.cpp:51` ; preuve de travail `src/pow.cpp:140` | Rien. | ➖ |
| HASH160 | `CHash160`, `src/hash.h:57-67` | Rien dans le code. Les nouveaux types de sortie doivent utiliser 256 bits, ce que fait P2MR. | ➖ |
| SHA-1, RIPEMD-160 en opcodes | `src/script/interpreter.cpp:1042` | Rien : historiques, non modifiables. | ➖ |
| SHA-512, HMAC | `src/crypto/sha512.h`, `src/crypto/hmac_sha512.h` | Rien. | ➖ |
| MuHash3072 | `src/crypto/muhash.h` ; `src/kernel/coinstats.cpp:164` | À étudier : sécurité liée à un problème de logarithme discret. Sert à l'empreinte de l'ensemble des UTXO, pas à la validation des blocs. | ❓ |
| SipHash | `src/crypto/siphash.h` | Rien : usage non cryptographique. | ➖ |

---

## Ordre de travail proposé

1. ✅ Validation P2MR dans l'interpréteur (section 2).
2. 📋 Relais et activation de P2MR sur regtest, avec un test de bout en bout (sections 3 et 5).
3. 📋 Signature et descripteur P2MR dans le portefeuille (sections 6 et 7).
4. ❓ Choix du schéma de signature post-quantique, après mesure du coût de vérification sur une même machine.
5. 📋 Opcode de signature post-quantique et relèvement ciblé de la limite de 520 octets (sections 2 et 4).
6. 📋 Corrections sans fork : clés publiques chiffrées dans le portefeuille, évitement de la réutilisation par défaut, échange de clés hybride du transport.

Les étapes 1 à 3 ferment l'exposition longue pour les nouvelles sorties. Seules les étapes 4 et 5 apportent une vraie signature post-quantique.
