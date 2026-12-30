# Filosofia de Experiência do Usuário e Linguagem — CriptyKey

> **Documento normativo de UX, tom de voz e humanização do CriptyKey.**
> Adaptado dos princípios de clareza e silêncio visual do *Releaf Reader* e do *DailyAstra*, preservando integralmente as exigências de honestidade e segurança do CriptyKey (`PRODUCT.md`, `THREAT-MODEL.md`, `D-035`, `D-040`–`D-048`).
>
> **Status:** Aplicado em `crates/criptykey-desktop` (Revisão 2 — fluxo em 3 etapas + guardrails automatizados).
> **Convenções consolidadas na Revisão 2:** a interface adota **"frase mestre"** (evitando "senha mestre" em toda a UI/erros) e mantém os nomes reais das primitivas criptográficas (`Argon2id v1.3`, `HKDF-SHA-256`, `HMAC-SHA-256`, `XChaCha20-Poly1305`) exclusivamente na Camada 2 expansível **"Sobre esta versão"** (com IDs internos, `SHA-256`, diagnósticos e nota *best-effort* dentro de **"Detalhes avançados"**).

---

## 1. Identidade

O **CriptyKey** existe para dar **paz de espírito e autonomia** ao criar e recuperar senhas — sem cofre na nuvem, sem cadastro e sem obrigar ninguém a entender criptografia para proteger uma conta.

Diferente de um gerenciador tradicional, o CriptyKey **recria** cada senha quando você precisa. A interface deve transmitir **calma, confiança e firmeza**: nada de linguagem de terminal, códigos internos ou avisos com cara de log de servidor.

### Os dois usos legítimos
1. **Uso direto (padrão)** — abrir o app, digitar a senha mestre, informar o site/serviço e a conta, e pegar a senha pronta em segundos.
2. **Acompanhamento de trocas (opcional)** — manter uma pequena lista cifrada para saber qual versão de senha está ativa em cada conta, iniciar uma troca com segurança e resolver divergências se o arquivo for sincronizado entre aparelhos.

**Regra de ouro:** quem abre o app só para recuperar a senha do banco ou do e-mail **nunca** deve ser bombardeado com conceitos de lista cifrada, conflito, revisões, algoritmos ou hashes.

---

## 2. Pilares da Experiência

### 2.1. Clareza radical, zero "tecniquês" na camada principal
Fale como alguém confiável e direto — nunca como um compilador, especificação RFC ou log de erro.

- Prefira **o que a coisa faz para a pessoa** ao nome interno da engenharia.
- **Nunca exiba na interface principal:** identificadores de decisão (`D-035`, `D-042`, `P6-4`), tipos Rust (`Zeroizing<Vec<u8>>`), algoritmos/estruturas (`Argon2id`, `HKDF`, `TLV`, `SHA-256`, `envelope`, `schema`), nomes de campo (`service_id`, `account_id`, `entry_id`, `manifest_id`, `manifest_generation`) ou IDs crus de protocolo/template (`ck-cred-v1`, `ck-template-standard-v1`).
- Idioma **100% consistente** (sem misturar `Locked`/`Unlocked`/`Expired` ou `Lock` com texto em português).
- Rótulos de botão descrevem exatamente o resultado (**"Gerar senha"**, **"Copiar senha"**, **"Limpar agora"**, **"Salvar cópia de segurança"**).

| Evitar (técnico / frio) | Preferir (humano / claro) |
|---|---|
| `ck-cred-v1 / ck-manifest-v1 (DRAFT — uso não congelado para produção)` | **Versão preliminar** *(detalhes em "Sobre esta versão")* |
| `Stateless (Padrão)` / `Managed Rotation` | **Gerar senha** *(padrão)* / **Minhas contas** *(opcional)* |
| `Modo Stateless — Derivação Determinística (sem manifest)` | **Recrie sua senha sem salvar nada neste aparelho.** |
| `Locked` / `Unlocked` / `Expired` / `Lock` | **Bloqueado** / **Desbloqueado** / **Expirado** / **Bloquear** |
| `A senha é convertida para Zeroizing<Vec<u8>> e o campo é limpo imediatamente. Buffers de IME/SO permanecem best-effort.` | **Sua senha mestre nunca é salva. O campo é limpo assim que você desbloqueia.** |
| `Serviço (service_id)` / `Conta (account_id)` / `Revisão` | **Site ou serviço** / **Usuário ou e-mail** / **Versão da senha** |
| `ck-template-standard-v1` | **Padrão** *(letras, números e símbolos)* |
| `ck-template-alphanumeric-v1` | **Letras e números** |
| `ck-template-numeric-v1` | **Só números (PIN)** |
| `Manifest Criptografado (Opcional — Metadados de Rotação)` | **Lista de contas** *(opcional)* |
| `Geração: 4 \| Entradas: 2 \| Pendências: 1` | **2 contas salvas · 1 troca em andamento** |
| `Exportar backup (arquivo novo, sem .bak automático, D-042)` | **Salvar cópia de segurança** |
| `Falha na derivação de chave (Argon2id)` | **Não foi possível validar sua senha mestre agora. Tente novamente.** |
| `Falha de autenticação: senha mestre incorreta ou arquivo de manifest adulterado.` | **Senha incorreta ou arquivo danificado. Nenhuma alteração foi feita.** |
| `Persistência incerta: parent directory sync failed. Recarregue o manifest.` | **Não conseguimos confirmar se a alteração foi gravada com segurança. Reabra a lista antes de tentar de novo.** |
| `Versão de schema do manifest desconhecida: 99` | **Este arquivo foi criado por uma versão mais nova ou incompatível do CriptyKey.** |
| `Conflito detectado ao salvar (expected_gen=3, local_gen=4, SHA-256...)` | **Esta lista foi alterada em outro lugar antes de salvarmos. Compare as duas versões para escolher o que manter.** |
| `Linhagens diferentes (manifest_id distinto)` | **Estas duas listas foram criadas separadamente. Escolha qual identidade quer manter.** |
| `ALERTA DE CLIPBOARD: Falha ao limpar o clipboard (clipboard helper exited with error)` | **Não conseguimos limpar sua área de transferência. A senha copiada pode continuar lá.** |
| `Erro de E/S em 'open' (PermissionDenied)` | **Não foi possível abrir o arquivo. Verifique o caminho e se você tem permissão para lê-lo.** |

### 2.2. Segurança honesta — simplificar sem esconder riscos
Humanizar **nunca** significa omitir verdades importantes de segurança (princípio #1 do CriptyKey). A regra é **traduzir com serenidade, nunca esconder**:

- **Status preliminar (`draft`):** permanece visível de forma discreta no cabeçalho (*"Versão preliminar"*), com explicação completa ao abrir *"Sobre esta versão"*.
- **Limpeza automática da área de transferência (`D-035`):** o aviso obrigatório continua visível em linguagem simples:
  > *"Por segurança, a área de transferência é limpa em 30 segundos — mesmo que você copie outra coisa nesse tempo. Em alguns sistemas, isso pode variar."*
- **Falha ao limpar a área de transferência (`D-048`):** continua gerando alerta persistente, claro e calmo, com botão **"Limpar agora"** em destaque.
- **Senha nunca armazenada:** tranquilize a pessoa sobre o fato de que o app não guarda senhas (nem a senha mestre, nem as geradas).
- **Campo de frase mestre (`Por palavras` e `Texto livre`):** o modo padrão (**Por palavras**) recolhe cada palavra concluída em pontos opacos de tamanho fixo (ou em uma pílula `+X` a partir de 7 palavras), permite **revelar a frase completa** no botão de olho para conferência ou edição direta e avisa quando espaços extras são ignorados (união por espaço único). Quem usa espaços duplos ou no início/fim de propósito pode alternar para **Texto livre**, que preserva tudo exatamente como digitado com aviso não bloqueante; alternar de modo com conteúdo limpa o campo com aviso discreto.
- **Confirmação por operação na lista de contas (`D-043`):** peça a senha de forma natural (*"Confirme sua senha mestre para salvar esta alteração"*), sem tom burocrático.
- **Troca de senha em duas etapas (`D-040`, `D-044`):** explique pelo resultado (*"A nova senha já foi registrada como em andamento. Depois de atualizar no site, clique em Confirmar troca — ou em Cancelar para manter a anterior."*).
- **Resolução explícita de conflitos (`D-041`):** nunca escolha automaticamente. Explique em português direto qual versão está em cada lado e exija confirmação clara antes de descartar uma troca em andamento.

### 2.3. Silêncio visual e hierarquia
Seguindo a linha editorial do *DailyAstra* e do *Releaf*:
- **Uma tarefa por vez:** quem está no modo padrão vê apenas: (1) desbloquear, (2) site + usuário + formato, (3) resultado da senha.
- **Respiro e hierarquia clara:** títulos curtos, poucos botões primários por tela (um único foco principal por etapa) e contraste alto sem aparência de "painel de alarme".
- **Sem poluição de metadados:** não mostrar avisos longos de arquitetura, listas de regras ou textos de documentação dentro do fluxo cotidiano. Uma única linha clara basta; o resto fica em ajuda contextual ou seção expansível.
- **Zero diálogos nativos abruptos para confirmações do app:** confirmações e avisos (incluindo alertas de limpeza de área de transferência e descarte de troca em andamento) vivem nos componentes do próprio CriptyKey. *(Diálogos nativos de sistema aplicam-se apenas à escolha opcional de arquivos, `D-047`, degradando com gentileza quando indisponíveis.)*

### 2.4. Revelação progressiva (Duas Camadas)
Para ser simples para o usuário comum **e** verificável para usuários avançados e auditores:

- **Camada 1 — Cotidiana (padrão, sempre visível):**
  - Somente linguagem humana, rótulos diretos e ações necessárias para o momento atual.
  - Opção **"Versão da senha"** no modo simples pode começar discreta ou recolhida em *"Mais opções"* (padrão `0`, sem forçar decisão inicial).
  - Na lista de contas, controles avançados como **"Salvar cópia de segurança"** e escolha de **novo formato ao trocar senha** ficam agrupados com calma, fora do ruído visual.
- **Camada 2 — Sob demanda (`"Detalhes técnicos"` / `"Sobre esta versão"`):**
  - Disponível em um clique, recolhida por padrão.
  - Exibe os dados exatos de interoperabilidade e suporte: identificadores de protocolo (`ck-cred-v1`, `ck-manifest-v1`), ID exato do template (`ck-template-standard-v1`, etc.), contador lógico de versão da lista, prefixos `SHA-256`, `manifest_id`, `entry_id`, tipo de backend da área de transferência e nota de memória *best-effort* de `SharedString`/IME/SO (incluindo o uso temporário do texto completo ao revelar a frase mestre).

### 2.5. Estados vazios e erros que acolhem e orientam
- **Lista de contas vazia:** em vez de *"Nenhuma entrada registrada neste manifest ainda"*, convidar em uma linha curta (*"Sua lista ainda está vazia. Adicione sua primeira conta para acompanhar quando trocar a senha."*).
- **Nenhuma senha gerada:** deixar o bloco de resultado discreto (ou mostrar *"Sua senha aparecerá aqui quando você clicar em Gerar senha"*), sem parecer um erro.
- **Erros sempre acionáveis:** toda mensagem de erro deve responder (1) *o que aconteceu*, (2) *se os dados continuam seguros* e (3) *o que fazer agora*.
- **Ações de risco com rede de segurança:** descartar uma troca em andamento ou substituir uma versão divergente sempre deixa claro o que será perdido antes de confirmar.

### 2.6. Privacidade como tranquilidade
O design *offline-first* e sem banco de senhas é um diferencial emocional:
- Comunique como **alívio**: *"Funciona totalmente sem internet. Suas senhas nunca saem deste aparelho."*
- Evite transformar a interface em aula de criptografia — quem quiser detalhes técnicos consulta *"Detalhes técnicos"* ou a documentação.

---

## 3. Diretriz de Guardrails Automatizados

A exemplo de `ux_humanization.test.mjs` (*Releaf*) e `src/ux.test.mjs` (*DailyAstra*), a suíte de testes de `criptykey-desktop` deve incluir um teste automatizado que verifique os textos **da Camada 1** (arquivos `.slint`, mensagens de status da frase mestre e strings visíveis primárias) contra vazamento de jargão técnico:

- Termos proibidos na Camada 1 (permitidos apenas na Camada 2 expansível *"Detalhes técnicos"*):
  - Referências internas: `D-035`, `D-040`, `D-041`, `D-042`, `D-043`, `D-044`, `D-048`, `P6-`
  - Tipos/implementação: `Zeroizing`, `Vec<u8>`, `SharedString`, `Argon2id`, `HKDF`, `XChaCha20`, `TLV`, `SHA-256`, `schema`, `IME/SO`
  - Campos internos: `service_id`, `account_id`, `entry_id`, `manifest_id`, `manifest_generation`, `expected_gen`, `local_gen`
  - IDs crus: `ck-cred-v1`, `ck-manifest-v1`, `ck-template-`
  - Inglês misturado: `Locked`, `Unlocked`, `Expired`, `Lock`, `Stateless`, `Managed Rotation`, `best-effort`, `last-write-wins`

---

## 4. Checklist Obrigatório para Alterações de UI/UX

Antes de finalizar qualquer mudança visível em `criptykey-desktop`, valide:

1. **Linguagem humana:** algum texto expõe jargão técnico, decisão interna (`D-0xx`), identificador cru ou inglês misturado fora de *"Detalhes técnicos"*?
2. **Proporcionalidade:** o fluxo de **Gerar senha** continua simples e rápido para quem só quer recuperar uma senha sem lista de contas?
3. **Honestidade de segurança:** os avisos obrigatórios continuam claros (versão preliminar, limpeza em 30 s, alerta + *"Limpar agora"* em falha, confirmação de descarte de troca em andamento e resolução explícita de conflitos)?
4. **Erros acionáveis:** falhas explicam o que houve, tranquilizam sobre os dados e indicam o próximo passo — sem `err.message` cru?
5. **Estados vazios:** convidam e orientam em uma frase curta?
6. **Revelação progressiva:** o controle realmente precisa estar no primeiro nível ou cabe em *"Mais opções"* / *"Detalhes técnicos"*?
7. **Consistência de termos:** a interface usa um vocabulário único em português do Brasil?

---

## 5. Recomendação de Momento para Aplicar

O melhor momento para refatorar a UI seguindo este contrato é **agora (antes ou junto ao Bloco 7)**, e não depois das Fases 7 e 8:

1. **Baixo risco criptográfico:** a mudança fica 100% restrita à camada de apresentação (`ui/main.slint`, `src/ui.rs`, `src/error.rs`, `src/tick.rs`), sem tocar em `criptykey-core`, `criptykey-app` ou `criptykey-manifest`.
2. **Evita retrabalho nos Blocos 7 e 8:** acessibilidade, ordem de foco, textos de erro, testes automatizados de UI e documentação (`README.md`, `ROADMAP.md`) já nascem coerentes com o vocabulário final.
3. **Prepara melhor a Fase 7:** a revisão de segurança e usabilidade avalia a interface real que o usuário verá — inclusive verificando se a simplificação preservou todas as garantias e avisos obrigatórios.
