# Início de sessão opcional com Google, GitHub, Microsoft, Apple, Facebook e Discord

Instale as dependências de `requirements.txt` antes de iniciar a nova versão do
serviço. A atualização da base de dados acrescenta associações de identidades,
pedidos de autorização de utilização única (válidos durante dez minutos, incluindo
`pending_code` para o `form_post` da Apple na migração `9`) e contadores agregados
de atividade das contas. Os utilizadores, palavras-passe e projetos existentes são
preservados.

## Configuração do servidor

Defina `BACKMARS_OAUTH_CALLBACK_BASE` com o endereço público base da API, incluindo
`/api`, e `WEBMARS_PUBLIC_URL` com o endereço da aplicação web. Em produção, é
obrigatório usar HTTPS. Os botões dos fornecedores são obtidos através de
`/api/auth/providers` e só aparecem quando as respetivas credenciais estão
configuradas. Guarde as credenciais nas variáveis de ambiente protegidas do servidor,
nunca em `webmars-config.js`.

Na instalação atual, os endereços de retorno são:

- Google: `https://backmars.nfiles.top/api/auth/google/callback`
- GitHub: `https://backmars.nfiles.top/api/auth/github/callback`
- Microsoft: `https://backmars.nfiles.top/api/auth/microsoft/callback`
- Apple: `https://backmars.nfiles.top/api/auth/apple/callback`
- Facebook: `https://backmars.nfiles.top/api/auth/facebook/callback`
- Discord: `https://backmars.nfiles.top/api/auth/discord/callback`

### Resumo prático de configuração

| Fornecedor | Variáveis | Revisão / Custo |
| --- | --- | --- |
| **GitHub** | `BACKMARS_GITHUB_CLIENT_ID`, `BACKMARS_GITHUB_CLIENT_SECRET` | Gratuito, sem revisão — mais rápido de ativar |
| **Microsoft** | `BACKMARS_MICROSOFT_CLIENT_ID`, `BACKMARS_MICROSOFT_CLIENT_SECRET`, `BACKMARS_MICROSOFT_TENANT` (omissão `common`) | Gratuito, sem revisão |
| **Discord** | `BACKMARS_DISCORD_CLIENT_ID`, `BACKMARS_DISCORD_CLIENT_SECRET` | Gratuito, sem revisão |
| **Google** | `BACKMARS_GOOGLE_CLIENT_ID`, `BACKMARS_GOOGLE_CLIENT_SECRET` | Gratuito (OIDC + PKCE + `nonce`) |
| **Facebook** | `BACKMARS_FACEBOOK_CLIENT_ID`, `BACKMARS_FACEBOOK_CLIENT_SECRET`, `BACKMARS_FACEBOOK_API_VERSION` | Exige revisão Meta, política de privacidade e instruções de eliminação de dados |
| **Apple** | `BACKMARS_APPLE_CLIENT_ID`, `BACKMARS_APPLE_TEAM_ID`, `BACKMARS_APPLE_KEY_ID`, `BACKMARS_APPLE_PRIVATE_KEY` (ou `BACKMARS_APPLE_PRIVATE_KEY_FILE`) | Exige Apple Developer Program (pago) e retorno HTTPS |

### Notas por fornecedor

- **Google**: crie um cliente OAuth Web no Google Cloud. Scopes: `openid email`.
- **GitHub**: em *Settings → Developer settings → OAuth Apps*, crie uma nova OAuth App e defina o callback exato. Scopes: `read:user user:email` (usa `/user` e `/user/emails` exigindo email verificado).
- **Microsoft**: no Microsoft Entra ID (*App registrations*), crie um registo com contas pessoais e organizacionais (`common` ou `consumers` para contas pessoais). Scopes: `openid email profile User.Read` com PKCE `S256`.
- **Discord**: no *Discord Developer Portal*, crie uma aplicação, adicione o redirect OAuth2 exato e ative os scopes `identify email` (usa `/api/v10/users/@me`, exigindo `verified: true`).
- **Apple**: crie um *Services ID* com *Sign in with Apple* e uma chave `.p8` ES256. O servidor assina automaticamente o `client_secret` JWT de curta duração (300 s) com `authlib.jose.jwt`. O callback `POST` (`response_mode=form_post`) grava `pending_code` e redireciona via `303 GET` para preservar o cookie `SameSite=Lax`.
- **Facebook**: exige configuração de privacidade/eliminação de dados e revisão Meta. O email do Facebook não é tratado automaticamente como verificado: contas novas usam o fluxo existente de verificação de email.

## Segurança e associação de contas

- Os fornecedores com email verificado (`google`, `github`, `microsoft`, `apple`, `discord`) exigem email verificado na criação de conta e suportam fusão segura de contas sem palavra-passe ao associar explicitamente a partir de **Cloud → Métodos de entrada associados**.
- Se o email já pertencer a uma conta local, nunca há fusão automática por coincidência de email.
- Os tokens dos fornecedores nunca são guardados na base de dados, cookies ou frontend.
- Configure os registos de acesso ao callback com `$uri` (em vez de `$request_uri` ou `$request`) para não registar códigos de autorização.

## Verificação

Execute `python -m unittest discover -s tests` no repositório `backmars`. Os testes abrangem todos os 6 fornecedores, incluindo a ponte `POST → 303 GET` da Apple, rejeição de estado expirado/reutilizado, conflitos de email e associação de contas.
