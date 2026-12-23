# API de importação para o Mailflare

API do operador (`/api/migration/v1/*`) que traz contas, e-mail, agenda, contatos e arquivos de outro provedor.
Usada pelo `workspace-migrator`.

Estado: em teste sobre o Mailflare 0.6.5; não está em produção. Plano: `produzza-mkt/dev`,
`planos/2026-12-22-mailflare-base-plugins.md`.

## Usar
Clonar em `packages/plugin-app-import-api` do `produzza-mkt/mailflare` (branch `feature/base-plugins-0.6.5`) e, na raiz do
Mailflare:

    npm run db:bundle
    node --test packages/plugin-app-import-api/tests/*.test.mjs

Licença: AGPL-3.0, como o Mailflare.
