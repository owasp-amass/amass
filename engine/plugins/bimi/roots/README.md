# Mark certificate roots

The root certificates of the authorities that issue mark certificates, one
PEM file each, as `../mark_authorities.json` names them. A mark
certificate's chain is verified against these, and against nothing else.

A file here is trusted only when the catalog gives its SHA-256 fingerprint
and the file's own is the same. To fetch the roots from the authorities and
record their fingerprints:

```bash
AMASS_UPDATE_MARK_ROOTS=1 go test -v -run TestMarkRootsAreCurrent ./engine/plugins/bimi/
```

Then compare each fingerprint it prints with the one the authority
publishes on its own page (`documentation` in the catalog) before
committing the files: a download is only as good as that comparison.
