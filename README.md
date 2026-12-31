# W-BRID — Bird Tool Web

Suíte de reconhecimento e análise de segurança web para escopos autorizados. O W-BRID executa descoberta de subdomínios, coleta de URLs, crawling, validação, análise de JavaScript, checagens HTTP/TLS/headers/métodos e consolida tudo em um relatório HTML único.

O relatório normal é gerado primeiro. A análise IA é opcional, roda em segundo plano e atualiza o menu `IA Findings` quando termina.

## Modelo de escopo

O domínio analisado é sempre lido de `target.txt` no início da execução.

```bash
echo "dominio-autorizado.example" > target.txt
./BIRD-TOOL-WEB.sh
```

O script normaliza o domínio, grava o escopo atual em `OUT-WEB-BIRD/.current-scope` e usa esse valor para filtrar o relatório e a IA. Nada deve ficar fixo nos scripts: cada execução deve refletir somente o domínio corrente e seus subdomínios.

## Estrutura do diretório

Tudo o que está aqui é usado por algum passo do fluxo — não há cópias antigas nem
saídas geradas versionadas (ver `.gitignore`).

| Arquivo | Papel |
| --- | --- |
| `BIRD-TOOL-WEB.sh` | orquestrador do fluxo completo |
| `VERSION` | versão da ferramenta (4 dígitos: `A.B.C.D`) |
| `dependencias.sh` | instala/atualiza as dependências |
| `target.txt` | escopo da execução (um domínio) |
| `parsing-domains.sh` | consolida subdomínios das saídas das ferramentas + Certificate Transparency em `target-full.txt` |
| `bird-subdomains.py` + `tool-bird-subdomains.sh` | descoberta complementar: crt.name, dnsdumpster e brute-force de rótulos comuns |
| `domain-validator.sh` | valida a resolução dos subdomínios |
| `tool-katana.sh` | crawl com Katana (duas passadas) |
| `tool-assetfinder.sh`, `tool-sublist3r.sh`, `tool-subfinder.sh` | descoberta de subdomínios |
| `tool-urlfinder.sh`, `tool-hakrawler.sh`, `tool-waybackurl.sh`, `tool-gau.sh` | coleta de URLs |
| `tool-dnsrecon.sh`, `tool-dnsenum.sh`, `tool-fierce.sh` | enumeração DNS |
| `tool-bird-harvest.sh` + `bird-harvest.py` | baixa respostas, faz mirror (wget) e mini-fuzzing em pasta temporária |
| `tool-bird-craftjs.sh` + `tool-bird-craftjs-v2.py` | análise estática de rotas/links (motor rota-first) |
| `tool-bird-final-findings.sh` + `bird-final-findings.py` | checagens HTTP/TLS/headers/métodos |
| `tool-web-dashboard.sh` | gera o relatório HTML |
| `bird-enrich.py` | enriquece URLs com status HTTP, tamanho, favicon e screenshot |
| `bird-score.py` | score de exposição por subdomínio |
| `bird-snapshot.py` | retrato por execução e diff com a anterior (página Histórico) |
| `bird-webchecks.py` | CORS, open redirect e OAuth guiados pelo inventário |
| `bird-nuclei.py` | roda Nuclei sobre as URLs coletadas |
| `bird-export.py` | exporta achados para SARIF e ZAP |
| `tool-web-ai-analysis.sh` + `bird-ai-analysis.py` | análise IA em segundo plano |
| `status.sh` | monitor do fluxo em terminal separado (`./status.sh 5`) |
| `README.md` | esta documentação |

São gerados em tempo de execução e ficam fora do versionamento: `OUT-WEB-BIRD/`,
`dashboard/`, `target-full.txt`, `output-craftjs.txt` e `.harvest/`.

## Instalação

```bash
./dependencias.sh
```

Os scripts já vêm com permissão de execução (basta `chmod +x *.sh` se o seu clone
perder o bit). O script principal também pergunta, de forma interativa, se você
deseja instalar ou atualizar dependências antes da execução.

## Fluxo de execução

```text
Descoberta inicial
  → Katana
  → parsing dos domínios (+ Certificate Transparency no crt.name)
  → busca complementar (dnsdumpster + brute-force de rótulos)
  → validação dos subdomínios
  → segunda rodada das ferramentas principais
  → Katana novamente
  → Coleta (download + mirror + mini-fuzz) em pasta temporária
  → Bird-CraftJS (sobre o material coletado)
  → Bird Final Findings
  → relatório W-BRID
  → IA opcional em segundo plano
```

O Katana roda duas vezes: uma após a primeira fase de descoberta e outra depois da validação/segunda rodada das ferramentas.

## Subdomínios: parsing + Certificate Transparency

`./parsing-domains.sh` continua fazendo o que fazia (varre `OUT-WEB-BIRD/`, extrai os
hostnames do escopo e grava `target-full.txt`). Ele agora **complementa** a lista com
Certificate Transparency:

```text
GET https://crt.name/v1/search?apex=<domínio do target.txt>
```

- a resposta é texto simples, um hostname por linha;
- o resultado é normalizado (minúsculas, sem `\r`), filtrado por hostname válido e
  por escopo, e entra em `target-full.txt` com `sort -u` — **sem duplicidade**;
- wildcards (`*.exemplo.com`), domínios de terceiros e mensagens de erro da API são
  descartados;
- se o `target.txt` trouxer um subdomínio, o serviço responde
  `invalid apex: not an apex (eTLD+1 is exemplo.com)`; o script usa esse eTLD+1 como
  apex e filtra a lista por ele;
- `domain-validator.sh` continua lendo `target-full.txt`, então os novos subdomínios
  entram naturalmente na segunda rodada do fluxo.

Variáveis opcionais:

```bash
BIRD_CRT_NAME=0        # desativa a consulta (modo offline)
BIRD_CRT_TIMEOUT=25    # timeout da consulta em segundos
BIRD_CRT_MAX=50000     # teto de linhas aceitas da resposta
BIRD_CRT_URL=...       # endpoint alternativo (usado nos testes)
```

Para escopos grandes, diminua `BIRD_CRT_MAX` — cada nome novo passa por `host` no
`domain-validator.sh`.

## Descoberta de subdomínios

Duas fases trabalham juntas e escrevem na mesma lista (`target-full.txt`):

1. `parsing-domains.sh` — varre `OUT-WEB-BIRD/` e consulta o **crt.name** (com fallback
   crt.sh);
2. `tool-bird-subdomains.sh` — busca **dnsdumpster** (fluxo CSRF; fallback HostSearch),
   repete CT, roda **brute-force** de até 1000 rótulos e **gobuster dns** com
   `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt` no apex e
   nos subdomínios já encontrados (limite `BIRD_GOBUSTER_HOST_LIMIT`, padrão 10), incluindo:

```text
staging, hml, dev, prd, prod, homolog, homologacao, qa, uat, preprod, beta,
sandbox, demo, old, legacy, internal, ...
api, app, web, www, admin, portal, painel, auth, sso, static, cdn, files, db, ws,
gateway, mail, vpn, ...
api-dev, dev-api, hml-app, app-hml, dev1..20, prod1..2, ...
```

O brute-force também prefixa os subdomínios já encontrados (até 40 hosts × 20 rótulos)
com orçamento 3:1 entre apex e subdomínio. Havendo **wildcard DNS** (qualquer
`*.escopo` resolvendo), as correspondências com os mesmos IPs são descartadas.

Tudo é filtrado para o domínio autorizado e deduplicado. Saídas:

```text
target-full.txt                          lista única (validação + segunda rodada)
OUT-WEB-BIRD/<escopo>/<escopo>-SUBDOMAINS
OUT-WEB-BIRD/<escopo>/<escopo>-subdomains.json   (com o que veio de cada fonte)
```

Ajustes:

```bash
BIRD_SUB_CRT=0 / BIRD_SUB_DNSDUMPSTER=0 / BIRD_SUB_BRUTE=0
BIRD_SUB_BRUTE_LIMIT=1000   # consultas DNS
BIRD_SUB_BRUTE_LABELS=1000  # rótulos
BIRD_SUB_THREADS=40
```

Rode manualmente:

```bash
./tool-bird-subdomains.sh
```

## Versão da ferramenta

```bash
./BIRD-TOOL-WEB.sh --version      # BIRD-TOOL-WEB 4.1.0.0
```

A versão tem **4 dígitos** (`A.B.C.D`), lidos do arquivo `VERSION`:

| Dígito | Quando muda |
| --- | --- |
| **A** (primeiro) | alteração significativa/complexa — arquitetura, novo motor, quebra de fluxo |
| **B** | nova etapa/feature |
| **C** | melhoria incremental |
| **D** (último) | correção/ajuste básico |

O `--version` e o cabeçalho do dashboard mostram a mesma versão. Para uma correção
básica, incremente só o último dígito (`4.0.0.1` → `4.0.0.2`); para algo complexo,
incremente o primeiro (`4.0.0.1` → `5.0.0.0`).

## Script principal (orquestrador)

```bash
./BIRD-TOOL-WEB.sh [opções]
./BIRD-TOOL-WEB.sh --version
```

O `BIRD-TOOL-WEB.sh` concentra os **laços** de execução (antes espalhados nos
`tool-*.sh`): ele percorre os alvos e chama cada etapa. As etapas continuam
independentes e aceitam alvo por argumento (`./tool-katana.sh alvo.example`).

Antes de começar, o orquestrador faz um **preflight**:

- verifica cada ferramenta (assetfinder, subfinder, sublist3r, urlfinder, hakrawler,
  waybackurls, gau, katana, dnsenum, dnsrecon, fierce, gobuster, nmap, jq, curl, wget);
  para cada ausente mostra o comando de instalação e oferece **repetir a verificação**;
- verifica a **wordlist de DNS** (seclists) e oferece caminho alternativo ou instalação;
- verifica o **token do Shodan** e oferece colar o token nesta execução ou gravar
  (`~/.shodan-api` / `~/.bashrc`);
- pergunta se a **análise IA** deve rodar em segundo plano.

Opções:

```bash
./BIRD-TOOL-WEB.sh --keep-working --scope exemplo.com.br   # retoma de onde parou
./BIRD-TOOL-WEB.sh --only craftjs --scope exemplo.com.br   # roda só uma etapa
./BIRD-TOOL-WEB.sh --only harvest,dashboard --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --skip nuclei,enrich                    # exclui etapas do fluxo
./BIRD-TOOL-WEB.sh --list-stages                           # catálogo de etapas/dependências
./BIRD-TOOL-WEB.sh --with-ai            # já ativa a IA
./BIRD-TOOL-WEB.sh --no-ai              # sem IA (e limpa a coleta temporária)
./BIRD-TOOL-WEB.sh --remake-dashboard --scope exemplo.com.br  # só regenera o HTML
./BIRD-TOOL-WEB.sh --rediscover-dns     # refaz descoberta/validação de subdomínios
./BIRD-TOOL-WEB.sh --dns-wordlist F     # wordlist do brute-force DNS
./BIRD-TOOL-WEB.sh --redo-ai            # refaz a análise IA (primeiro plano)
./BIRD-TOOL-WEB.sh --redo-shodan --scope exemplo.com.br # limpa cache do Shodan e regera o HTML
./BIRD-TOOL-WEB.sh --shodan-token TOKEN # token do Shodan nesta execução
./BIRD-TOOL-WEB.sh --no-prompt          # sem perguntas (padrões)
./BIRD-TOOL-WEB.sh --skip-checks        # sem verificação/instalação
./BIRD-TOOL-WEB.sh --screenshot-limite 20
./BIRD-TOOL-WEB.sh --no-nuclei --no-webchecks
./BIRD-TOOL-WEB.sh --no-cache      # ignora o cache incremental (igual a --force)
```

O preflight agora verifica **apenas as ferramentas das etapas selecionadas**. No
fluxo completo continua conferindo o conjunto todo. Wordlist de DNS, token do
Shodan e pergunta da IA só entram quando as etapas correspondentes estão
selecionadas. Em execução isolada (`--only`/opções legadas), ferramenta obrigatória
ausente interrompe antes de rodar; no fluxo completo o aviso continua como antes.

## Rodar só algumas etapas (`--only` / `--skip`)

`--list-stages` mostra, para cada etapa, o que ela faz, do que depende e o que gera.
Os nomes aceitos são `discovery, katana, parsing, subdomains, validate, secondary,
katana2, harvest, craftjs, final, nuclei, webchecks, score, snapshot, export, enrich,
dashboard, ai` (e aliases como `bird-craftjs`, `bird-harvest`, `final-findings`, `ia`).

```bash
./BIRD-TOOL-WEB.sh --only craftjs --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --only harvest --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --only final,dashboard --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --only discovery,katana,craftjs --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --skip nuclei,enrich,webchecks
```

As dependências são conferidas de verdade, por escopo e por alvo. Se faltar o
insumo (por exemplo, `--only craftjs` sem URLs/harvest, `--only final` sem URLs,
`--only webchecks` sem o inventário do craftjs, `--only dashboard` sem nenhum dado
do escopo), a execução **para** e diz qual etapa rodar antes; não ocorre mais a
chamada vazia que parecia ter rodado. Cada etapa só é marcada como concluída se o
processo terminar bem **e** os artefatos daquela execução existirem/forem atualizados
(JSONs, páginas do dashboard, etc.). Se uma etapa rodar de novo, os marcadores das
etapas seguintes são apagados para a retomada não pular nada.

Fluxo completo (sem `--only`/`--skip`) continua na ordem original e, se uma etapa
falhar, as seguintes que dependem dela são puladas com aviso claro.

## Retomar de onde parou (`--keep-working`)

O orquestrador grava um marcador por etapa em `OUT-WEB-BIRD/<escopo>/.state/`.
`--keep-working` usa esse estado para:

- pular etapas já concluídas e com artefatos válidos;
- retomar a partir da primeira etapa sem marcador válido (inclusive se o artefato
  foi apagado ou ficou incompleto);
- refazer todas as etapas seguintes a partir desse ponto;
- conferir o escopo e `target.txt` contra o estado salvo — se a lista mudou, começa
  do início em vez de retomar com dados inconsistentes;
- não repetir a IA se a saída já está pronta ou se o processo ainda está rodando.

```bash
./BIRD-TOOL-WEB.sh --keep-working --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --keep-working --scope exemplo.com.br --with-ai
```

Também é possível combinar com `--only`/`--skip`. O estado fica dentro de
`OUT-WEB-BIRD/`, que não é versionado.

## Escopo manual no dashboard

O dashboard **não lê mais `target.txt`** para adivinhar o escopo. Quando ele roda
sozinho, o escopo é obrigatório:

```bash
./BIRD-TOOL-WEB.sh --only dashboard --scope exemplo.com.br
./BIRD-TOOL-WEB.sh --remake-dashboard --scope exemplo.com.br
./tool-web-dashboard.sh --scope exemplo.com.br
```

Sem `--scope`, o dashboard encerra com erro explicando o parâmetro. Isso evita o
caso em que `target.txt` (já preenchido com subdomínios validados) fazia o
relatório usar o primeiro subdomínio como escopo. O dashboard lê **tudo** o que
existe em `OUT-WEB-BIRD` para o escopo informado — saídas das ferramentas, craftjs,
final findings, Nuclei, WebChecks, IA, score, enriquecimento, histórico, URLs do
harvest — e reconstrói `ai-data.js`, `scores.js` e `enrich.js` a partir dos JSONs
do escopo, mesmo que IA/score/enriquecimento tenham rodado separadamente.

Quando a IA é ativada no fluxo completo, o relatório HTML já fica pronto antes dela terminar. Depois que a IA concluir, basta atualizar a página para liberar e preencher o menu `IA Findings`.

## Saídas principais

```text
OUT-WEB-BIRD/<target>/
  <target>-FULL-URLs            (união das URLs descobertas/baixadas)
  <target>-URL-*                (listas por fonte: urlfinder, hakrawler, waybackurls, gau, katana…)
  <target>-katana.json
  <target>-harvest.json         (índice compacto da coleta)
  <target>-HARVEST-LIST / -HARVEST-URLS
  <target>-bird-craftjs
  <target>-bird-craftjs.json   (endpoints com rota/host/evidências + links estáticos)
  <target>-ROUTES              (rotas sem esquema/host, para fuzzing)
  <target>-ROUTES-FUZZ         (mesmas rotas com :param → FUZZ)
  <target>-bird-final-findings.json
  demais outputs das ferramentas

OUT-WEB-BIRD/<escopo>/
  <escopo>-subdomains.json / <escopo>-SUBDOMAINS
  <escopo>-scores.json
  <escopo>-enrich.json
  <escopo>-history.json
  <escopo>-webchecks.json / <escopo>-nuclei.json
  <escopo>-bird-ai-findings.json / <escopo>-bird-ai-manifest.json / <escopo>-bird-ai.log
  exports/<escopo>.sarif / <escopo>-zap.json
  snapshots/
  .state/                      (marcadores do --keep-working)

dashboard/
  index.html
  relatorio.html
  subdomains.html
  brid-craftjs.html
  ai-findings.html
  final-findings.html
  urls.html
  tree.html
  dns.html
  assets/
```

`dashboard/index.html` e `dashboard/relatorio.html` apontam para a visão principal do relatório.

## Relatório HTML

O título da página e o cabeçalho exibem dinamicamente:

```text
W-BRID - DOMÍNIO
```

### Enriquecimento (status, tamanho, favicon, screenshot)

`bird-enrich.py` consulta cada URL dos relatórios (Bird-Craft e IA) e grava:

```text
dashboard/assets/enrich.js      url -> {status, size, type, favicon, shot}
dashboard/assets/favicons/*     favicon de cada host
dashboard/assets/shots/*        screenshot (Playwright/Chromium, quando disponível)
OUT-WEB-BIRD/<escopo>/<escopo>-enrich.json
```

As tabelas **Bird-Craft** e **Endpoints de API** ganham as colunas **HTTP**,
**Tamanho**, **Print** (miniatura que abre em modal) e o favicon do host.
Filtros de coluna: HTTP (2xx/3xx/4xx/5xx), tamanho mínimo/máximo, tipo
(API/EMAIL/ROTA/Token) e ordenação por caminho (↕ no cabeçalho). O screenshot usa
o Playwright; sem ele o enriquecimento segue com status, tamanho e favicon.

### Interação

- clicar na rota/endpoint **copia** para a área de transferência (botão 📋 também);
- botão **🌐** copia a URL completa montada com o domínio de origem —
  `/api/register` encontrado em `https://dominio.com/app.js` → `https://dominio.com/api/register`;
- campo **🚫 Excluir termos** em todas as listas: separado por vírgula, comparação
  **case-sensitive** (ex.: `wp-json,wp-config`), combinável com a busca.

A ordem dos menus é:

1. Dashboard
2. Subdomínio
3. Bird-Craft
4. IA Findings
5. Final Findings
6. Urls
7. Tree
8. DNS

### Dashboard

A página inicial fica limpa e focada em visão executiva do escopo:

- subdomínios ativos;
- subdomínios inativos;
- IPs únicos;
- URLs coletadas;
- gráfico com as portas mais recorrentes, quando houver dados.

### Subdomínio

Lista subdomínios, status, IPs, portas, serviços e ações úteis. Quando a IA termina, a coluna `Infraestrutura IA` passa a mostrar informações como CDN, WAF, cloud, provider e ASN/IP quando detectados.

### Bird-Craft

Mostra endpoints e achados extraídos de HTML/JavaScript. Campos muito longos quebram linha no próprio card/tabela para evitar rolagem horizontal e facilitar acesso aos links de referência.

### IA Findings

Menu complementar. Enquanto a IA está rodando, o menu fica em estado de espera. Ao concluir, a página exibe:

- infraestrutura detectada;
- tecnologias e versões;
- endpoints de API;
- achados relevantes e confirmáveis;
- fontes exatas onde cada evidência foi encontrada.

Links longos e referências usam contraste alto e quebra de linha para leitura mais confortável.

### Final Findings

Integra os achados HTTP/TLS/headers/métodos do `bird-final-findings.py` **agrupados por
tema**, com informação direta:

- **Cabeçalhos HTTP** — matriz `domínio × cabeçalhos ausentes` (chips), respondendo
  “o que falta em cada endpoint”;
- **TLS e certificado**, **Cookies e sessão**, **Formulários e CSRF/CORS**,
  **Métodos HTTP**, **Exposição de informação** — uma linha objetiva por achado
  (título · alvo · severidade · ocorrências), com evidência curta e recomendação
  colapsada.

## Política de rotas e hosts (Bird-CraftJS v3.2 / IA v1.4)

A rota é a unidade primária da análise. O host só é preenchido quando o próprio
código analisado o revela:

| Origem do host | Quando acontece | Exemplo |
| --- | --- | --- |
| `explicit` | URL absoluta escrita no código | `fetch("https://api.example.com/v1/users")` |
| `declared-base` / `declared-base-relative` | `baseURL`/`apiUrl`/`basePath` declarado no cliente | `axios.create({baseURL:"/api/v2"})` + `.get("/users")` |
| `html-relative` | `action`/`href` de HTML resolvido pela URL do documento (semântica HTML) | `<form action="/login">` |
| `unresolved` | rota relativa sem base declarada | `fetch("/api/v1/orders")` |

Consequências práticas:

- o domínio/subdomínio que serve o `.js` **não** é usado como domínio da API;
- rotas relativas são exportadas como rota (`/api/v1/orders`) e o curl de teste usa
  o marcador `https://HOST`, que você substitui depois de confirmar o serviço real;
- URLs absolutas de terceiros (outro domínio) entram apenas no inventário
  `external_hosts`/`links` — são evidência de onde a API pode estar, **sem** requisição;
- `--assume-source-origin` restaura o comportamento antigo (host = origem do arquivo)
  para quem quiser esse modo explicitamente.

Limpeza aplicada às rotas:

- `${expr}`, `{expr}`, `{{expr}}`, `<expr>` e `%7B...%7D` viram `:param` (`/users/:id`);
- fragmentos de concatenação, aspas, espaços, tags, `{{` órfão e chaves desbalanceadas
  são descartados — nenhuma rota sai com `{` ou `}` pendente;
- a query é reduzida às chaves (`?page=&limit=`), com valores longos/segredosos vazios;
- bases soltas (`/api`, `/v1`), assets (`.js`, `.css`, `.png`…) e páginas editoriais
  não viram endpoint;
- rota composta **só** por `:param` (`/:id`, `/:n`) é descartada: não identifica recurso
  e é o resíduo típico de código minificado (`client.delete(n)`);
- lixo de seletor/expressão (`:nth-child(...)`, `(`, `)`, `,`, `http:/` colado) e
  caminho de pacote (`/@tanstack/store`) são descartados;
- `${x}` dentro de **query** não vira parâmetro de rota: `?plano=${p}&ciclo=${c}` vira
  `?plano=&ciclo=` (chave preservada, valor descartado);
- `http://` e `https://` da mesma rota viram **um** endpoint, com o campo `schemes`
  listando os dois;
- caminhos de infraestrutura/administração (actuator, metrics, `.env`, `.git`, swagger,
  wp-json, backup…) **não** entram no inventário de endpoints: vão para
  `<target>-FUZZ-HITS` e para os links, porque são achado de fuzz/configuração;
- endpoints derivados de resposta com erro (status ≥ 400) são descartados — o corpo
  ainda é usado para segredos e links, mas não gera rota;
- parâmetro de rota passa por validação de plausibilidade: um léxico de parâmetros
  conhecidos, a lista de identificadores declarados/importados no próprio arquivo
  (se `:nome` é uma variável, é código minificado) e a forma do nome (1–2 letras,
  nomes com `-`, ou > 10 caracteres com 2+ maiúsculas). Assim `/:imageCORSProxy/:bi`
  e `/:Jtr-/*` não entram, enquanto `/clients/:patientId` e `/api/:localName` entram;
- URLs completas têm o status HTTP confirmado (reaproveitado do harvest) e aparecem
  com `status`/`validated`; rotas relativas não são testáveis e ficam sem status;
- e-mail, IPv4, caminhos locais e e-mails de exemplo ficam fora do relatório
  (contados em `stats.noise_suppressed`); use `--include-noise` para vê-los.

## Coleta: Bird-Harvest

Antes da análise, o `tool-bird-harvest.sh` monta **fora do diretório do projeto** (para
não pesar na sincronização com a nuvem) todo o material que será analisado:

```text
/tmp/bird-tool-web/<escopo>/<alvo>/
  responses/   respostas HTTP dos links (com URL de origem no índice)
  mirror/      espelho do site feito com wget
  harvest.json índice completo: url, status, content-type, tamanho, sha256 e arquivo
```

No `OUT-WEB-BIRD/<alvo>/` fica apenas um índice **compacto**
(`<alvo>-harvest.json`, alguns KB: arquivos + caminho do harvest + estatísticas) e a
lista de arquivos (`<alvo>-HARVEST-LIST`), que é o que o craft e a IA consomem.

A pasta temporária é **apagada automaticamente** ao final da análise IA (inclusive em
erro). Se a IA estiver desativada, o fluxo apaga logo após o relatório. Para limpar
manualmente:

```bash
./tool-bird-harvest.sh --purge          # remove /tmp/bird-tool-web/<escopo>
rm -rf /tmp/bird-tool-web               # remove tudo
```

Ajustes:

```bash
BIRD_HARVEST_BASE=/tmp/bird-tool-web    # base temporária (troque se /tmp for pequeno)
```

Se a base não for gravável, o harvest cai para `OUT-WEB-BIRD/<alvo>/.harvest` e avisa.

A ordem importa: **mini-fuzzing → download → mirror**, para que os caminhos
descobertos pelo fuzz também sejam baixados e entrem no espelho.

As **fontes** exibidas no Bird-Craft são sempre a URL real de onde o dado veio
(`https://dominio.com/assets/main.js`), nunca o caminho do arquivo baixado em `/tmp` —
necessário para abrir/validar diretamente na web. A caixa de fontes do dashboard
mostra exatamente essa URL.

O mini-fuzz testa ~2 400 caminhos focados (swagger/OpenAPI, actuator, painéis,
CMS — WordPress/Joomla/Drupal/Magento/Shopify/Ghost/Strapi —, `.env`/`.git`/backups,
APIs versionadas, painéis de observabilidade, rotas em português) contra cada origem
do escopo e descarta 404 e soft-404 (comparação com o fingerprint de uma URL inexistente).
Limite de requisições e ajustes:

```bash
BIRD_FUZZ_LIMIT=2000      # caminhos testados por origem
BIRD_HARVEST_THREADS=12
BIRD_HARVEST_MIRROR=0     # desativa o wget
BIRD_VALIDATE=0           # desativa a validação HTTP dos endpoints
BIRD_VALIDATE_LIMIT=300
```

O Bird-CraftJS e a IA leem **apenas** essa pasta: as saídas das ferramentas voltam a
ser listas de links, e por isso arquivos como `*-katana.json` não aparecem mais como
achado. As fontes reportadas são a URL de onde o dado veio, não o caminho local.

## Bird-CraftJS

O wrapper permanece simples e em linha única:

```bash
./tool-bird-craftjs.sh
```

Ele consolida as URLs em `OUT-WEB-BIRD/<target>/<target>-FULL-URLs` e grava:

```text
OUT-WEB-BIRD/<target>/<target>-bird-craftjs
OUT-WEB-BIRD/<target>/<target>-bird-craftjs.json
```

A ferramenta operacional é:

```text
tool-bird-craftjs-v2.py
```

O wrapper mantém o nome antigo para não alterar quem já o chamava, mas o motor é
sempre o `v2` — não há versão anterior no diretório.

O scanner:

- respeita o domínio raiz autorizado e subdomínios;
- bloqueia entradas externas e redirecionamentos fora de escopo;
- ignora imagens, vídeos, fontes, arquivos compactados e respostas binárias;
- analisa **todo arquivo textual com dado útil**: HTML/HTM, JS/TS, chunks,
  source maps, JSON, JSON-LD, webmanifest, XML/SVG-XML, sitemap, robots.txt,
  CSS, YAML, INI/CONF/PROPERTIES, CSV, SQL, `.graphql`, `.env`, logs e afins;
- faz scraping estático de rotas/links em HTML (`a`, `area`, `form`+`method`,
  `iframe`, `link`, `meta refresh`, `data-*`, `base`), JSON embutido
  (`__NEXT_DATA__`, `script[type=application/json]`), OpenAPI/Swagger (`paths`,
  `basePath`, `servers`), sitemap (`<loc>`), `robots.txt` e `url()` de CSS;
- reconhece chamadas reais: `fetch`, axios/ky/http, XHR, `$.ajax`, `router.get/app.post`,
  `WebSocket`, `EventSource`, `new URL(...)`, `.concat()`, `[...].join()`, template
  literals e concatenação com `+`, além de `url:`/`endpoint:` em objetos de configuração;
- extrai método, host evidenciado, path/query params, campos de corpo inferidos,
  cabeçalhos observados, confiança, origem da detecção e a linha exata (`arquivo#L12`);
- separa endpoints (API/rotas interessantes) de links (inventário estático) e de
  hosts externos referenciados;
- reduz falsos positivos de segredo usando contexto, formato e entropia;
- grava TXT e JSON para consumo do dashboard.

Flags novas (todas opcionais, o comportamento padrão continua o do wrapper):

```bash
--follow-links           # segue links HTML internos (a/area/iframe), respeitando --max-assets
--include-media          # inclui CSS/imagens/mídia/binários (antes: --include-static-assets)
--skip-css               # não baixa/analisa CSS
--assume-source-origin   # host = origem do documento (comportamento antigo)
--include-noise          # inclui e-mail/IPv4/caminhos locais no relatório
--max-links N            # limite de rotas/links inventariados (padrão: 20000)
```

Entradas de lista de alvos (`.txt`, `.list`, `.urls`, `FULL-URLs`) continuam sendo
tratadas como lista de URLs; um `.txt` com páginas/JSON de verdade é tratado como
documento a analisar.

## Rotas para fuzzing

O Bird-CraftJS grava, além dos relatórios, uma lista de rotas **sem esquema e sem
host** — pronta para wordlist:

```bash
python3 tool-bird-craftjs-v2.py -f urls.txt \
  --scope-domain dominio-autorizado.example --include-subdomains \
  -o output-craftjs.txt --json-output output-craftjs.json \
  --routes-output rotas.txt --routes-fuzz-output rotas-fuzz.txt
```

O wrapper já preenche os dois arquivos no fluxo normal:

```text
OUT-WEB-BIRD/<target>/<target>-ROUTES
OUT-WEB-BIRD/<target>/<target>-ROUTES-FUZZ
```

```bash
# uma rota por linha, já única e ordenada
/api/v1/orders/:id/items?expand=
/admin/users?page=

# variante pronta para ffuf/wfuzz (:param trocado por FUZZ)
ffuf -u https://alvo/FUZZ -w OUT-WEB-BIRD/alvo/alvo-ROUTES-FUZZ -mc all -fc 404
```

Entram endpoints e rotas/link estáticos do escopo; ficam de fora assets, bases soltas
(`/api/v1`), rotas que são só `:param` e qualquer ruído de seletor/expressão. O JSON
também traz as chaves `routes` e `fuzz_routes`.

## Evolução entre execuções (Histórico)

`bird-snapshot.py` grava um retrato por execução em
`OUT-WEB-BIRD/<escopo>/snapshots/` e um `-history.json` com os números
(subdomínios, endpoints, achados, URLs) e o **diff** com a execução anterior:
o que apareceu, o que sumiu e achados que mudaram de severidade. O dashboard
mostra isso na página **Histórico** (menu), sem tocar nas demais páginas.

## Score de exposição

`bird-score.py` calcula 0–100 por subdomínio combinando os achados (critical/high/
medium/low), o risco da leitura profunda da IA e o volume de endpoints. Aparece como
coluna **Risco** na página Subdomínios (com os motivos no tooltip) — dados em
`OUT-WEB-BIRD/<escopo>/<escopo>-scores.json` e `dashboard/assets/scores.js`.

## Nuclei, WebChecks e exportação

- `bird-nuclei.py` roda o Nuclei (se instalado) sobre as URLs coletadas, com
  `--severity critical,high,medium`, e converte o resultado para o mesmo schema dos
  achados; aparece no Final Findings no grupo **Nuclei**.
- `bird-webchecks.py` testa **CORS** (origem de terceiro), **open redirect** nos
  parâmetros `next/url/redirect/...` e identifica endpoints **OAuth/OIDC**; entra no
  Final Findings nos grupos *CORS*, *OAuth e redirecionamento*.
- `bird-export.py` gera `OUT-WEB-BIRD/<escopo>/exports/<escopo>.sarif` (SARIF 2.1.0)
  e `<escopo>-zap.json` para consumo em CI/pipeline.

## Cache incremental

O orquestrador guarda um hash dos insumos das etapas caras (descoberta de
subdomínios e coleta) em `OUT-WEB-BIRD/.cache/`. Se nada mudou, a etapa é pulada.
Use `--force`/`--no-cache` para refazer.

O cache incremental é separado do estado de retomada (`--keep-working`, em
`OUT-WEB-BIRD/<escopo>/.state/`): o cache evita repetir trabalho quando os insumos
são os mesmos em uma nova execução; o estado registra quais etapas já terminaram e
serve para retomar após uma parada inesperada.

## Bird Final Findings

O wrapper padrão é:

```bash
./tool-bird-final-findings.sh
```

Uso direto:

```bash
python3 bird-final-findings.py -f urls.txt \
  --scope-domain dominio-autorizado.example \
  --json-output findings.json
```

Por padrão, ele gera JSON estruturado para o dashboard principal. O dashboard HTML autocontido antigo só é gerado quando solicitado:

```bash
python3 bird-final-findings.py -f urls.txt \
  --scope-domain dominio-autorizado.example \
  --json-output findings.json \
  --dashboard-html
```

Principais verificações:

- headers de segurança ausentes ou fracos;
- CORS;
- cookies;
- TLS e redirecionamento;
- arquivos sensíveis comuns;
- diferenças entre métodos HTTP;
- ASN/provider, quando disponível;
- evidências agrupadas por causa raiz.

Por padrão, são testados `GET`, `HEAD`, `OPTIONS`, `POST` com payload canário inválido e `TRACE`. Métodos mais sensíveis podem ser ativados somente com autorização explícita:

```bash
--full-http-methods
```

Essa flag inclui métodos como `PUT`, `PATCH`, `DELETE`, `CONNECT` e `PROPFIND` com payload canário.

## Análise IA

A IA usa Ollama local e é executada pelo wrapper:

```bash
./tool-web-ai-analysis.sh
```

No fluxo normal, ela só começa depois que o relatório principal já foi gerado.

### Comportamento esperado

A IA:

- lê os arquivos textuais úteis dentro de `OUT-WEB-BIRD/<target>/`
  (HTML, JS, JSON, XML, CSS, robots, sitemap, YAML, `.env`, logs…);
- ignora imagens, fontes, mídia e binários;
- reanalisa URLs, subdomínios, IPs e links dentro do escopo autorizado;
- baixa e analisa apenas JavaScript pertencente ao domínio raiz e subdomínios;
- processa `robots.txt`, `sitemap.xml` e índices de sitemap;
- procura endpoints de API, rotas, métodos, parâmetros e autenticação;
- procura chaves, tokens, senhas, regras de negócio e padrões sensíveis com contexto;
- faz fuzzing de leitura em páginas administrativas, login, docs de API, Swagger/OpenAPI, GraphQL, debug, health, métricas, painéis e arquivos sensíveis;
- identifica tecnologias, versões, WAF, CDN, cloud/provider e ASN;
- verifica AXFR, indícios de subdomain takeover e buckets públicos AWS/GCP derivados de nomes do escopo;
- executa probes controlados para path traversal, reflexão XSS e SSRF com canário local não sensível;
- remove achados baseados em HTTP 404, páginas editoriais/blog e conteúdo sem impacto prático;
- reporta somente achados relevantes e confirmáveis.

O inventário de endpoints de API aparece separado dos achados. Ele mostra método,
rota, host (quando evidenciado), `host_source`, parâmetros, status HTTP e as fontes
exatas onde o endpoint foi encontrado. Regras:

- **URL completa só entra se responder**: 404/erro de servidor ficam de fora (o código
  HTTP aparece no lugar quando validado); rotas relativas entram porque não são testáveis;
- cada linha diz **onde** o caminho foi achado (URL do JS, HTML, JSON, sitemap…);
- a análise cobre **todos os subdomínios** do escopo: o wrapper da IA aponta para a raiz
  do `OUT-WEB-BIRD/` e ela percorre o `.harvest` de cada subdomínio.

O JSON também traz `links` (rotas/links do scraping estático), `external_hosts`
(domínios de terceiros citados no código) e `deep_analysis.summary.by_host`
(infraestrutura, tecnologias, sinais e risco **agrupados por subdomínio**).

A IA é **independente** do Bird-CraftJS: não importa o resultado filtrado dele, faz a
sua própria extração sobre o material coletado (`--input-dir .harvest`) e chega às
próprias conclusões, com as mesmas regras de higiene de rota mas sem herdar filtros.

Os **relatórios gerados pela própria suíte** (`*-bird-craftjs`, `*-bird-craftjs.json`,
`*-bird-final-findings.json`, `*-bird-ai-*`, `*-ROUTES`, `*-ROUTES-FUZZ`) não entram na
segunda leitura: são derivados da evidência, não evidência. Analisá-los duplicava
achados e injetava ruído — por exemplo, a palavra "Total" do resumo de desempenho
virava sinal de "preço/desconto" e os hosts citados na seção de referências externas
apareciam como "terceiros" do arquivo. Eles ficam registrados no manifest com
`derived: true` e motivo, e o JSON do Bird-CraftJS continua sendo importado.

### Segunda leitura (visão profunda)

Depois da triagem, a IA faz uma **segunda leitura de todos os arquivos textuais** que o
Bird-CraftJS processou — HTML, JS/TS, chunks, source maps, JSON/JSON-LD, XML, sitemap,
robots, CSS, YAML, INI, CSV, SQL, GraphQL, `.env` e logs — com um ângulo diferente do
inventário de rotas. Para cada arquivo ela calcula:

- **tema** (`api`, `client`, `config`, `business`, `docs`, `infra`, `geral`);
- **tecnologias** por fingerprint (Next/Nuxt/React, axios, GraphQL, OpenAPI/Swagger,
  Spring, Django, Laravel, WordPress, Shopify, Firebase, Supabase, Stripe, Auth0/Okta,
  Keycloak, Sentry…);
- **sinks de cliente** (`innerHTML`, `eval`, `document.write`, `postMessage`, location
  dinâmico) e **storage** de token (`localStorage`, `sessionStorage`, cookie, IndexedDB);
- **autenticação** observada (OAuth2/OIDC, JWT, Basic, Bearer, API key, CSRF, MFA, SAML);
- **lógica de negócio** no cliente (feature flag, papéis/permissões, preço/desconto,
  quota/limite, estado de pagamento, tenant);
- **segredos** (com amostra mascarada), **chaves de configuração**, **operações GraphQL**,
  **caminhos de source map** (sem `node_modules`), **hosts internos/externos** e
  **comentários** com TODO/FIXME/SECURITY;
- **risco 0–100** com faixa (`crítico`, `alto`, `médio`, `baixo`, `informativo`) e os
  motivos que o compuseram.

Com o Ollama ativo, as evidências são agrupadas **por tema** (não por arquivo): cada
lote recebe uma instrução específica (superfície de API, cliente, configuração,
negócio, documentação, infraestrutura). Pacotes agregados — inventário de API,
hosts externos, mapa de risco por arquivo e sinais de regra de negócio — dão à segunda
leitura a correlação entre arquivos. O modelo devolve também `files[]` com uma nota
curta por arquivo, exibida na página `IA Findings`.

Flags:

```bash
--deep-max-files 400    # arquivos detalhados no JSON (0 = sem limite); o resumo cobre todos
--deep-max-chars 400000 # caracteres por arquivo na análise profunda
```

Saída no JSON (`OUT-WEB-BIRD/<escopo>/<escopo>-bird-ai-findings.json`):

```text
deep_analysis.summary   → files, by_kind, by_theme, by_risk_band, technologies,
                          signals, highest_risk, average_risk
deep_analysis.files     → por arquivo: kind, bytes, lines, endpoints, risk,
                          risk_band, risk_reasons, technology, sinks, client_storage,
                          auth, business, secrets, comments, graphql_operations,
                          config_keys, api_operations, internal_hosts, external_hosts,
                          source_map_sources, highlights, theme
deep_analysis.llm_notes → notas por arquivo devolvidas pela segunda leitura
```

No dashboard, a página `IA Findings` mostra a seção **Infra e sinais por subdomínio**,
que funde a leitura profunda com a infraestrutura detectada (WAF/CDN/Cloud): uma linha
por subdomínio com provedor, tecnologias, sinais, risco e volume de arquivos/endpoints.
O agrupamento é por **informação**, não por URL — várias URLs mostram o mesmo dado e
uma resposta 404 ainda pode revelar infraestrutura.

### Ollama e limites

A IA reaproveita a mesma limpeza de rotas do Bird-CraftJS e nunca deduz o domínio da
API a partir da origem do arquivo. `--no-llm` executa apenas a parte determinística
(útil para testar sem Ollama); `--assume-source-origin` restaura o comportamento antigo.

Variáveis úteis:

```bash
export BIRD_AI_MODEL="deepseek-r1:14b"
export BIRD_AI_MAX_CALLS="6"
export OLLAMA_BASE_URL="http://localhost:11434"
export SHODAN_API_KEY="sua-chave"
```

Exemplo de execução manual com limites:

```bash
./tool-web-ai-analysis.sh \
  --llm-max-calls 6 \
  --page-limit 1500 \
  --active-web-limit 400 \
  --fuzz-limit 100 \
  --bucket-limit 50 \
  --rdap-limit 80 \
  --sitemap-limit 60 \
  --sitemap-url-limit 50000
```

Parâmetros importantes:

- `--llm-max-calls`: limita quantos lotes semânticos serão enviados ao Ollama;
- `--page-limit`: limita páginas priorizadas para nova requisição HTTP;
- `--active-web-limit`: limita probes ativos de parâmetros;
- `--fuzz-limit`: limita fuzzing de caminhos;
- `--bucket-limit`: limita nomes testados em buckets AWS/GCP;
- `--rdap-limit`: limita enriquecimento RDAP de IPs;
- `--sitemap-limit`: limita documentos sitemap processados;
- `--sitemap-url-limit`: limita URLs incorporadas a partir de sitemaps;
- `--no-llm`: só extração determinística, sem Ollama;
- `--assume-source-origin`: host = origem do arquivo quando não há base declarada.

Para acelerar bastante a IA em máquinas menores:

```bash
./tool-web-ai-analysis.sh \
  --llm-max-calls 2 \
  --page-limit 500 \
  --active-web-limit 100 \
  --fuzz-limit 40 \
  --bucket-limit 20 \
  --rdap-limit 30
```

Também é possível desativar partes ativas:

```bash
./tool-web-ai-analysis.sh --active-web-limit 0 --bucket-limit 0
```

Mesmo com limites menores, a extração determinística dos arquivos textuais úteis permanece ativa.

## Regenerar somente o relatório

Se os outputs já existem e você quer apenas reconstruir o HTML:

```bash
./BIRD-TOOL-WEB.sh --only dashboard --scope exemplo.com.br
# ou equivalentes:
./BIRD-TOOL-WEB.sh --remake-dashboard --scope exemplo.com.br
./tool-web-dashboard.sh --scope exemplo.com.br
```

O `--scope` é obrigatório nesse modo. O dashboard reúne todos os dados do escopo,
inclusive de etapas que tenham rodado separadamente. Se a IA já terminou, o
`<escopo>-bird-ai-findings.json` é lido e `dashboard/assets/ai-data.js` /
`ai-status.js` são reconstruídos; score e enriquecimento também são refeitos a
partir de `<escopo>-scores.json` e `<escopo>-enrich.json`.

## Boas práticas de execução

- Use um domínio por execução em `target.txt` ou passe `--scope DOMÍNIO`.
- Depois de uma parada inesperada, retome com `--keep-working --scope DOMÍNIO` em vez de recomeçar do zero.
- Para rodar uma etapa isolada, prefira `--only ETAPA --scope DOMÍNIO`; o orquestrador confere as dependências antes de executar.
- Apague ou arquive outputs antigos quando quiser uma rodada completamente limpa.
- Ajuste os limites da IA conforme o tamanho do escopo.
- Use `--full-http-methods` somente quando houver autorização explícita para métodos potencialmente sensíveis.
- Revise o log da IA em `OUT-WEB-BIRD/<escopo>/<escopo>-bird-ai.log` quando o menu demorar a ser liberado.

## Aviso

Use somente em sistemas, domínios e redes para os quais exista autorização explícita. Métodos ativos, fuzzing, crawling e validações de exposição podem gerar carga e devem respeitar as regras do teste.
