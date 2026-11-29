# Labeled accuracy corpus

Small, hand-written files that stand in for real application code. Every line
that should be reported carries a label in a trailing comment:

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA

A line can carry more than one family (`# expect: RSA, SHA1`). Every line
without a label is a negative: reporting anything there counts as a false
positive. Many negatives are written to trip a careless scanner (words in
strings, comments, variable names, safe algorithms that look like weak ones).

Files that can't hold comments (JSON, PEM) are labeled in `labels.json`.

The scanner removes trailing comments before matching, so a label never
causes a finding. `npm run bench` checks that by scanning every file a second
time with the labels removed and failing if anything changes.

Families: RSA, ECC, DH, DSA, KEX, MD5, SHA1, DES, RC4, ECB, TLS-VERSION,
TLS-CIPHER, SECRET, CONFIG.
