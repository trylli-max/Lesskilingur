# Lesskilningur – æfingapróf

Gagnvirkt æfingapróf í íslensku fyrir unglingastig (8.–9. bekk): 40 prófhlutar í fjórum flokkum
(fræðitextar, sögur og greinar, ljóð og vísur, málfar og málfræði), alls 248 krossaspurningar.
Allir textar og spurningar eru frumsamdir.

Nemendur geta búið til aðgang með notandanafni og lykilorði og þá vistast framvindan í gagnagrunni.

## Uppbygging

- `public/index.html` – vefsíðan sjálf (allt efni og viðmót)
- `src/worker.js` – Cloudflare Worker sem sér um `/api/*` (aðgangar og framvinda)
- `schema.sql` – töflur í D1-gagnagrunninum
- `wrangler.jsonc` – stillingar fyrir Cloudflare (Worker + static assets + D1)

## API

| Slóð | Aðferð | Lýsing |
|---|---|---|
| `/api/signup` | POST | Búa til aðgang `{username, password, progress?}` |
| `/api/login` | POST | Skrá inn `{username, password}` |
| `/api/logout` | POST | Skrá út |
| `/api/me` | GET | Hver er innskráð/ur + framvinda |
| `/api/progress` | PUT | Vista framvindu `{a, c}` |

Lykilorð eru geymd sem PBKDF2-SHA256 hash (100.000 umferðir) með salti. Innskráning notar
HttpOnly-köku sem gildir í 90 daga. Eftir 10 misheppnaðar innskráningar á sama notandanafn er
lokað á tilraunir í 15 mínútur.

## Gleymt lykilorð

Ekki er hægt að endurheimta lykilorð sjálfkrafa (enginn tölvupóstur). Kennari getur eytt aðgangi
í D1-stjórnborðinu hjá Cloudflare svo nemandinn geti búið til nýjan:

```sql
DELETE FROM users WHERE username = 'notandanafn';
```

## Gagnagrunnur

Ef búa þarf til gagnagrunninn upp á nýtt: `npx wrangler d1 execute lesskilningur --remote --file=schema.sql`
