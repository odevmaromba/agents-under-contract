# Git workflow que os portões cobram

Documento citado nas mensagens de negação do `hooks/pr-gate.sh` e do `hooks/fs-guard.mjs`.

1. Toda mudança entra por pull request. `git push` direto em `main` ou `master` é negado.
2. `main` e `master` só mudam via PR. Force-push neles é negado pelos dois hooks.
3. Pull request só é criado com o selo da revisão (`lv7`) do mesmo repositório, da mesma branch e do mesmo
   diff. O selo é gravado por `bash hooks/pr-gate.sh --arm`, rodado de dentro do repositório revisado, depois
   da revisão. Um selo libera um PR.
4. Push de branch usa o nome literal: `git push origin <branch>`.
