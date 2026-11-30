# Regras de sessão

Modelo. Copie para `.claude/rules/sessions.md` no seu repositório e troque os dois números pelos que você
mediu. Versão em inglês: `rules/sessions.md`.

Toda regra abaixo se confere lendo a lista de sessões. Nenhuma depende de o agente ter cuidado.

## 1. Teto

- No máximo **4** sessões trabalhando ao mesmo tempo.
- O número é medido, não escolhido. Conte quantas sessões a sua máquina e o seu tempo de revisão aguentam
  e escreva esse número aqui.

## 2. Abrir sessão

- Sessão nova só nasce de pedido escrito do operador.
- O pedido diz o modelo e o nível de esforço.

## 3. Sem sessão coordenadora

- Nenhuma sessão coordena, supervisiona ou distribui trabalho para outra sessão.
- Sessão responde ao operador. Coordenar é trabalho do operador.

## 4. Laços e relógios

- Nenhum laço, polling ou relógio sem pedido escrito que diga quando termina.

## 5. Espera

- Espera por recurso externo (laboratório de teste, fila, CI) dura no máximo **6 horas**.
- No teto, a sessão para de esperar e avisa o operador.

## 6. Fim

- A sessão termina com um handoff escrito.
- Depois do handoff, a sessão pede ao operador o OK para arquivar. Ela não se arquiva sozinha.

### Handoff, conteúdo mínimo

1. O que foi pedido.
2. O que foi feito, e onde está (branch, pull request, arquivos).
3. O que não foi feito.
4. O que foi verificado, com o comando e o resultado.
5. O que a próxima sessão precisa saber.
