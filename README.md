[README.md](https://github.com/user-attachments/files/33685858/README.md)
# tithonus.org

Time and proof for agents. The source of [tithonus.org](https://tithonus.org).

Signed time, notarisation and public randomness, with every stamp anchored in Bitcoin through OpenTimestamps. One Cloudflare Worker, no dependencies, no build step. Every feature is one plain GET; the same tools are also served over MCP at `/mcp`.

The live manual is the homepage: `curl https://tithonus.org/`

## Trust model

- Until a stamp is anchored, it rests on the operator's keys (`/keys`): key 1 is Ed25519, key 2 is ML-DSA-87 (post-quantum, FIPS 204).
- `/batches`, `/stats` and `/canary` carry two signatures over the same bytes: `sig` from key 1 and `sig2` from key 2. A stamp's `.ots` proof leads to its batch digest, which `/batches` lists, so key 2 covers every batched stamp. Forging one needs a break of elliptic curves and of lattices.
- A spare key 2 is kept offline and committed by hash on `/keys` and in every canary, with the rule for swapping it in.
- Once anchored (hourly batches, then usually within hours), its `.ots` proof verifies against Bitcoin alone, with no tithonus involved.
- Service health is published, signed, at `/stats`. Every batch is published, signed, at `/batches`, and copied hourly by an outside witness: [llamr/tithonus.org-witness](https://github.com/llamr/tithonus.org-witness).
- tithonus proves *when* something existed and that it is *unaltered*. It never proves that a claim is *true*.

## Run your own copy

Anyone may run a mirror. Proofs from any copy verify the same way.

```bash
npx wrangler d1 create tithonus          # put the database_id it prints into wrangler.toml
npx wrangler d1 execute tithonus --remote --file=schema.sql
node -e "crypto.subtle.generateKey({name:'Ed25519'},true,['sign']).then(k=>crypto.subtle.exportKey('jwk',k.privateKey)).then(j=>console.log(JSON.stringify(j)))" | npx wrangler secret put SIGNING_KEY
npx wrangler deploy
```

Change `routes` in `wrangler.toml` to your own domain first.

## Key 2 (ML-DSA-87)

```bash
npm install            # one pinned library, used only by the two scripts below
node make-key2.mjs     # makes key 2 and a spare in ~/tithonus-keys/org, stores SIGNING_KEY_2 and SPARE_KEY_HASH as secrets
npx wrangler deploy
node check-sig2.mjs    # independent check of both signatures against the live site
```

Without `SIGNING_KEY_2` the Worker runs as before and writes no `sig2`. To turn key 2 off again: `npx wrangler secret delete SIGNING_KEY_2`.

If key 2 ever leaks: store `spare.json` as `SIGNING_KEY_2`, set secret `KEY2_ID` to `3`, set secret `REVOKED` to `2 <ISO time of the leak>`, then make and commit a new spare. Anyone can check the swap: sha256 of the new public key equals the spare hash that earlier canaries anchored in Bitcoin.

## Privacy

Logs keep only the day, the service used and a coarse vendor label from the user agent. No IP addresses, no hashes, no content. Text sent to `/stamp` is salted and hashed in memory and never stored.
