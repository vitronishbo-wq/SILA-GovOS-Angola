# SINSE 2.0 — Roteiro de Demonstração Atualizado (`DEMO_RUNBOOK`)

> **Âmbito:** guia alinhado com a interface atual (shell de 4 zonas, autenticação explícita `Ctrl+Shift+L`, paleta de comandos `Ctrl+K`, janelas independentes, Conectores/Triagem, workspace Dossiers/Grafo/Linha Temporal e selos `DADOS FICTÍCIOS`).  
> **Referência legal:** Decreto Presidencial n.º 114/19 — Serviço de Informações e Segurança do Estado. Zero dados pessoais (PII).

---

## 1. Arquitectura do Shell (4 Zonas)

| Zona | Componente | Função |
|---|---|---|
| **A — Topo** | `InstitutionalHeader` | Alternar barra lateral, emblema SINSE, identificador da sessão / botão de autenticação (`Ctrl+Shift+L`). |
| **B — Lateral** | `CollapsibleSidebar` | Grupos recolhíveis: **Operações** (Pesquisa, Documentos, Conectores & Triagem, Dossiers & Grafo), **Segurança** (Auditoria, Controlo de Acesso), **Sistema** (Comandos, Estado). |
| **C — Área Central** | `Workspace` + `WindowManager` | Área vazia por omissão; janelas arrastáveis, redimensionáveis e maximizáveis. |
| **D — Rodapé** | `SystemStatus` | Mostra estado real da API, sessão e **runtime activo** lido de `GET /api/system/status` (`fastapi-postgresql` ou `node-preview`). |

> Em ecrãs móveis (`<= 767px`), a mesma aplicação alterna automaticamente para o `MobileShell` (identidade SINSE em fundo translúcido e navegação em vidro fosco escuro).

---

## 2. Configuração e Arranque

- **Variáveis de runtime (`.env.example`):**
  - `VITE_API_URL`: vazio para mesma origem (`http://localhost:3000` em dev/preview) ou URL canónico do backend (`https://sinse-api.onrender.com`, sem barra final).
  - `ALLOWED_ORIGINS`: origens permitidas separadas por vírgula (ex.: `http://localhost:3000,https://sila-govos-angola.web.app`).
  - `DOSSIERS_STORAGE_ENABLED=false` (omissão fail-closed até activação homologada da migração `0005`).
- **Carga sintética opcional (sem PII):**
  ```bash
  python3 scripts/load_demo_seed.py --mode dry-run
  ```

---

## 3. Fluxo de Demonstração Passo a Passo

### Passo 1 — Verificar Runtime Activo
1. Abrir a janela **Estado** (barra lateral → Sistema → Estado, ou clicar no estado da API no rodapé).
2. Confirmar os campos devolvidos por `GET /api/system/status`:
   - `Runtime activo`: `fastapi-postgresql` ou `node-preview`.
   - `Dossiers / Triagem (0005)`: `desactivado (DOSSIERS_STORAGE_ENABLED=false)` enquanto em modo fail-closed.

### Passo 2 — Autenticação (`Ctrl+Shift+L`)
1. Premir **`Ctrl+Shift+L`** (`Cmd+Shift+L` em macOS) ou clicar no ícone de chave no cabeçalho.
2. **Etapa 01**: introduzir o identificador da conta e premir `Enter`.
3. **Etapa 02**: introduzir a credencial e confirmar.

### Passo 3 — Paleta de Comandos (`Ctrl+K`)
1. Premir **`Ctrl+K`** (`Cmd+K` em macOS) para abrir o `CommandSearch`.
2. Filtrar e abrir qualquer janela autorizada pela sessão actual (`search:execute`, `documents:read`, `audit:read`, `access:read`, `system:read`).

### Passo 4 — Pesquisa e Fonte Documental (`/api/search` e `/api/documents`)
1. Abrir **Pesquisa** (`Ctrl+K` → Pesquisa Operacional).
2. Executar consulta com filtro `Todos`, `Documentos` ou `Eventos`.
   - Se existirem registos reais em `metadata_records`, a pesquisa consulta-os directamente.
   - Se o repositório estiver vazio ou em preview, o servidor devolve documentos sintéticos determinísticos de Angola (`fixtures/seed_angola_demo.json`), explicitamente marcados com o selo **`DADOS FICTÍCIOS`**.
3. Clicar num resultado para pré-visualizar o conteúdo completo via `GET /api/documents/:id`.
4. Abrir **Documentos** na barra lateral para consultar o índice documental completo ou abrir um ficheiro local em memória (`.txt`, `.md`, `.json`, `.csv`, `.log`).

### Passo 5 — Metadados e Correlação (`correlate.v1`)
1. Na janela **Pesquisa**, alternar para o separador **Metadados** para listar, criar, editar (com histórico de versões imutável) e arquivar registos sem PII.
2. Alternar para o separador **Correlação** e executar `POST /api/metadata/correlate` (disponível tanto em FastAPI como em Express Preview).

### Passo 6 — Conectores, OSINT e Triagem
1. Abrir **Conectores & Triagem** pela barra lateral ou separador **Conectores**.
2. O painel consulta `GET /api/system/status` e respeita automaticamente o runtime activo:
   - Em `fastapi-postgresql`: acede a `/api/connectors/*`.
   - Em `node-preview`: acede a `/api/preview/osint/*` e `/api/preview/triage`.
3. Quando a triagem devolve `503` (armazenamento `0005` desactivado), a UI mantém **Promover** e **Descartar** desactivados com aviso de estado e apresenta itens demonstrativos somente leitura com selo **`DADOS FICTÍCIOS`**.

### Passo 7 — Workspace Dossiers, Grafo & Linha Temporal (Recolhível)
1. Abrir **Dossiers & Grafo** pela barra lateral (ou expandir a secção recolhível dentro de Conectores).
2. O workspace mantém o tecto de credenciação `PUBLICO`, zero arestas inferidas e o botão **Guardar Dossier** desactivado enquanto `DOSSIERS_STORAGE_ENABLED=false`.
3. Em caso de `503 DOSSIER_STORAGE_NOT_CONFIGURED`, exibe o código de estado técnico e renderiza uma pré-visualização sintética somente leitura com o selo **`DADOS FICTÍCIOS`**.

### Passo 8 — Auditoria e Controlo de Acesso
1. Com perfil `administrator` ou `auditor`, abrir **Auditoria** para verificar os eventos registados (`AUTH_LOGIN_SUCCESS`, `SEARCH_EXECUTED`, `DOCUMENT_LIST_VIEWED`, `DOCUMENT_VIEWED`, `METADATA_CORRELATED`).
2. Abrir **Controlo de Acesso** para consultar a sessão activa, matriz de permissões e o separador **Tear-Line / ABAC** (somente leitura, fail-closed).
