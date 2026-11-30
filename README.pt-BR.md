# Agentes sob contrato

> Agente de código não precisa de mais um prompt pedindo cuidado. Precisa de contrato.

**A promessa:** cada uma das 8 cláusulas abaixo aponta o arquivo deste repositório que a faz valer, com os
testes que o cobrem. Onde nenhum arquivo daqui faz a cláusula valer, a tabela diz isso.

Isto é uma implementação de referência tirada de um sistema de governança que roda todo dia com o Claude Code.
Não é pacote. Leia, rode os testes, copie o que servir.

English: [README.md](README.md).

## As 8 cláusulas

| # | Cláusula | O que quer dizer na prática | Arquivo neste repositório |
| --- | --- | --- | --- |
| 1 | Portão é código, não instrução | Um hook bloqueia a criação de pull request por 5 caminhos (CLI, API, MCP, HTTP direto, código dentro de interpretador) quando falta o selo da revisão. | `hooks/pr-gate.sh`, `hooks/fs-guard.mjs` |
| 2 | Na dúvida, o portão nega | Tempo esgotado vira negação. Portão quebrado vira negação. 369 casos de teste cobrem o portão. | `hooks/pr-gate.sh` (orçamento de tempo e o wrapper no fim do arquivo), `test/hooks/pr-gate.test.mjs` |
| 3 | Aprovação não se repassa | O OK só vale digitado pelo operador na sessão que executa. OK repassado não conta. | Nenhum arquivo aqui. Mecanismo mais próximo: o selo da revisão em `hooks/pr-gate.sh` é preso a repositório, branch e diff, e vale uma vez. |
| 4 | Prova é recibo, não relato | Resultado de teste só vale com recibo (4 estados) e evidência com hash. | Nenhum arquivo aqui. |
| 5 | Paralelismo tem teto medido | Teto de 4 sessões trabalhando, definido depois de um pico de 43 sessões abertas (medido em 21/11/2026). | `rules/sessions.pt-BR.md` |
| 6 | Papel fechado | Subagentes sem ferramenta de edição. Um revisor por diff. | `agents/auditor-escopo.md`, `agents/auditor-seguranca.md` |
| 7 | Contexto tem orçamento | Teto de 2.500 tokens por arquivo local de instrução, conferido por validador. | `scripts/escopo-check.mjs`, `docs/contrato-escopo-v1.md` |
| 8 | O último passo não tem IA | O publicador e a ronda rodam sem modelo. A aprovação usa chave guardada em hardware. | Nenhum arquivo aqui. |

Notas sobre a tabela:

- As cláusulas 3, 4 e 8 são praticadas num sistema privado. O código delas não está neste repositório.
- Cláusula 6: os dois subagentes não têm a ferramenta `Edit` nem a `Write`. O `auditor-seguranca` tem `Bash`
  sem restrição, então "fechado" aqui quer dizer "sem ferramenta de edição", não "não consegue gravar". "Um
  revisor por diff" é regra do comando de revisão, que não está neste repositório.

## O que tem aqui

| Caminho | O que faz |
| --- | --- |
| `hooks/pr-gate.sh` | PreToolUse. Só nega, nunca permite. Bloqueia criação de pull request sem o selo da revisão, `git push` em `main`/`master` e leitura de `.env` e de arquivos de chave pelo shell. |
| `hooks/fs-guard.mjs` | PreToolUse. Nega apagar recursivo fora de `~/dev` e `/tmp`, pergunta antes de escrever em `.env*`, nega force-push em `main`/`master`. |
| `hooks/lint-typecheck.mjs` | PostToolUse e Stop. ESLint em cada arquivo editado, `tsc` uma vez no fim do turno, os dois dentro de sandbox do macOS. |
| `hooks/router-inject.sh` | UserPromptSubmit. Injeta uma diretiva curta de roteamento só quando o pedido tem verbo de trabalho. O texto da diretiva é exemplo: troque pelo seu. |
| `scripts/escopo-check.mjs` | Validador do contrato de contexto. Saída 0 = passou, 1 = uma regra reprovou, 2 = o próprio validador falhou. |
| `docs/contrato-escopo-v1.md` | O contrato de contexto que o validador cobra. |
| `docs/git-workflow.md` | A regra de git que as mensagens de negação citam. |
| `agents/` | Dois subagentes de papel fechado. |
| `rules/sessions.pt-BR.md` | Modelo de regra de sessões (teto, sem sessão coordenadora, handoff escrito). Em inglês: `rules/sessions.md`. |
| `settings.example.json` | Como os quatro hooks são registrados no Claude Code. |
| `CLAUDE.md`, `AGENTS.md` | O contexto deste repositório, escrito sob o próprio contrato. |
| `test/` | Os testes. |
| `SCRUB.md` | O que foi removido ou renomeado para isto poder ser publicado. |

## Rodar os testes

```bash
npm test
```

Precisa de Node 22 ou mais novo, `bash`, `python3` e `git`. Nenhuma dependência para instalar. Última rodada:
Node 22.15.1, 24.19.0 e 26.13.1 no macOS, em 30/11/2026.

| Suíte | Casos de teste |
| --- | ---: |
| `test/hooks/pr-gate.test.mjs` | 369 |
| `test/hooks/lint-typecheck.test.mjs` | 107 |
| `test/hooks/fs-guard.test.mjs` | 57 |
| `test/escopo-check.test.mjs` | 55 |
| `test/hooks/router-inject.test.mjs` | 16 |
| Total | 604 |

Duas coisas para saber antes de rodar:

- O `test/hooks/lint-typecheck.test.mjs` cria uma pasta temporária na sua home (`~/.auc-hook-test-*`) e a
  remove no fim.
- Os testes de sandbox, de ESLint e de `tsc` dessa suíte precisam de macOS (`/usr/bin/sandbox-exec`). Em
  outro sistema eles são pulados.

## Usar o validador

```bash
node scripts/escopo-check.mjs /caminho/do/seu/repo
```

Ele espera um `CLAUDE.md` com as seis seções do contrato e o rodapé `contrato-escopo v1`. O modelo está em
`docs/contrato-escopo-v1.md`.

Este repositório tem o próprio `CLAUDE.md` e passa no validador: `node scripts/escopo-check.mjs .` termina em
`PASS`. Podem aparecer avisos sobre a sua configuração global. Eles não reprovam.

## Instalar os hooks no Claude Code

1. Copie os quatro arquivos de `hooks/` para `~/.claude/hooks/`.
2. Junte o bloco `hooks` do `settings.example.json` ao seu `~/.claude/settings.json`.
3. Depois de uma revisão, rode `bash ~/.claude/hooks/pr-gate.sh --arm` de dentro do repositório revisado.
   Isso grava o selo daquele repositório, branch e diff em `/tmp/auc-review-ok.d`. Um selo abre um pull
   request.

O `settings.example.json` espelha um registro que funciona, com os caminhos absolutos trocados por `$HOME`. O
arquivo de exemplo em si não foi carregado no Claude Code do jeito que está.

Dois avisos:

- O `pr-gate.sh` falha fechado. Se o portão quebrar (erro de sintaxe, `python3` ausente), ele nega toda
  chamada de Bash até ser consertado. A mensagem de negação diz como consertar.
- `AUC_HOOKS_OFF=1` pausa o `fs-guard.mjs` e o `lint-typecheck.mjs`. O `pr-gate.sh` ignora essa variável de
  propósito.

## O que os portões não fazem

- O `fs-guard.mjs` não é sandbox. Um binário compilado ou um script já gravado em disco ainda consegue apagar
  arquivo. Ele barra o acidente comum.
- A guarda de leitura de segredo do `pr-gate.sh` é uma segunda camada. A fronteira de verdade é o sandbox da
  ferramenta Bash.
- O `lint-typecheck.mjs` não roda nada fora do macOS e avisa isso uma vez por sessão.
- O `escopo-check.mjs` é uma heurística de texto para arquivos de instrução em português, com um pouco de
  inglês. Ele mede o que o arquivo manda o agente ler, não o que o agente leu.
- Os números de orçamento do `escopo-check.mjs` (startup por cenário, custo por executor, roteamento) são a
  calibração de uma frota. Meça a sua antes de cobrar.

## Palavras que aparecem no código

| Palavra | Significado |
| --- | --- |
| `lv7` | Nome do portão de revisão antes do PR no sistema original: CI sempre, um revisor, no máximo um especialista quando o diff pede. O comando de revisão não está neste repositório. |
| `sentinel` | O selo da revisão. |
| `casa` | Os padrões que valem para todos os repositórios de uma organização. |
| `AUC_` | Prefixo das variáveis de ambiente. |
| `HS-04`, `D9`, `EC003`, `M18`, `rev-12`, "round 17" | Rótulos de achados de revisão e de rodadas de auditoria internas. Apontam para registros que não estão neste repositório. |

Os comentários de código estão em inglês. Mensagens de negação, saída dos programas, nomes de teste,
identificadores e os documentos em `docs/` e `agents/` estão em português.

## Autor

Mayson D'Lucas.

## Licença

Apache License 2.0. Veja `LICENSE` e `NOTICE`.

O perfil base do sandbox em `hooks/lint-typecheck.mjs` deriva do `@anthropic-ai/sandbox-runtime` 0.0.78
(Copyright 2025 Anthropic, Apache License 2.0). As mudanças estão listadas no comentário ao lado dele, no
próprio arquivo.
