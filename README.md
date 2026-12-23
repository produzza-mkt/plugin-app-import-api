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

## Conta já vinculada ao SSO
`POST /accounts` aceita `oidcSubject`: o `sub` da pessoa no provedor (no Authentik, o `uid`). A conta nasce vinculada ao emissor
configurado no Mailflare e a pessoa entra por SSO, sem senha. Depois pode criar uma senha em Configurações.

| Resposta | Motivo |
|---|---|
| 400 `oidc_subject_invalid` | Vazio ou fora do formato |
| 422 `oidc_not_configured` | SSO desligado no Mailflare |
| 409 `oidc_subject_taken` | Essa identidade já é de outra conta |
| 409 `oidc_account_bound` | A conta já está vinculada a outra identidade |
| 409 `oidc_prelink_refused` | A conta não foi criada por esta importação, ou já é usada (senha, passkey, admin) |

Conta que já existia: vincular pelo link de configuração do admin ou pela própria pessoa, em Configurações > Segurança.

Licença: AGPL-3.0, como o Mailflare.
