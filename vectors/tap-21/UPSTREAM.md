# Upstream pin — TAP-21 artifacts

These files are unmodified copies, retrieved on 2026-12-29 from
`TapeOutProtocol/TAPs` at commit `527477ecb7cf68ee9e86d8292669d57fe1680572`
(which was `main` HEAD at the time of retrieval).

- Spec: https://github.com/TapeOutProtocol/TAPs/blob/527477ecb7cf68ee9e86d8292669d57fe1680572/TAPs/TAP-21.md
- Vectors: https://github.com/TapeOutProtocol/TAPs/tree/527477ecb7cf68ee9e86d8292669d57fe1680572/assets/tap-21

| File | SHA-256 |
|---|---|
| `TAP-21.md` | `0a31aa31eb2647dd7022a80d9f74797747bfb13a80eb68b626a8e36d8fbb2e43` |
| `trie.json` | `74729672625e08e9b7f46019ba560ef0d201e119a6670d59c9d626298794d2d0` |
| `negative.json` | `110b5d9576cfb9fe8ae3260a3689791536997cf8b6680d2809921e31020c3dbd` |
| `mainnet-bsc-11.1013.json` | `d7b5da0acbe869c23779ce69469e3ec228a9c7636b6cc1bbe2cab22e4701e939` |
| `layouts-mainnet.json` | `2aacdfb2a79ae09ac027c60af71f82301f44c1a86523b52904e996ae3a6888ac` |

## Licences and notices

- TAP-21 is published under CC0-1.0 (front matter `license: CC0-1.0` and the
  Copyright section: "Copyright and related rights waived via CC0").
- `trie.json` cases are copied by the TAP authors from `ethereum/tests` at
  commit `c67e485ff8b5be9abc8ad15345ec21aa22e290d9` (`TrieTests/trieanyorder.json`,
  `trieanyorder_secureTrie.json`, `hex_encoded_securetrie_test.json`; MIT
  License), as stated in TAP-21 "Test Cases".
- The code in this repository is MIT licensed (see the repository root
  `LICENSE`); these upstream files keep their own terms.

Do not edit these files. If upstream changes them, re-pin to a new commit and
update the checksums and this note in the same commit.
