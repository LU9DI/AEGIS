# Workspace único, isolado por dentro

Uma superfície para o usuário; containers por app por baixo. Cookies, storage,
memória e grupo de processo separados por app — um app não lê sessão do outro
nem o rastreia. Shell nativo fino (Rust) sobre a WebView do sistema, sem
empacotar Chromium.

- **Hibernação real:** app inativo além do limiar é suspenso, memória zerada,
  CPU/RAM de fundo = 0. Storage/cookies persistem selados no próprio
  container. Acordar é explícito e a memória nasce vazia.
- **Integração só por ação explícita do usuário:** arrastar limpa rastreadores
  de link (utm/fbclid/…) e metadados (EXIF/GPS/autor/…); link abre no bloco
  dono da origem com prévia, Esc cancela; Ctrl+K troca espaço de contexto ou
  foco; espaços de contexto agrupam apps sem misturar containers.
- Nada se move entre containers silenciosamente: leitura cruzada e arrastar
  sem ação do usuário falham fechado.

Modelo de desenho/validação em `src/anonlab/workspace.py`, testes em
`tests/test_workspace.py`. Sem alegação de privacidade além dos invariantes
testados; não é um navegador ainda.
