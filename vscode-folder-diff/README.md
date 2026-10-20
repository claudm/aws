# Folder Diff

Compara duas pastas dentro do VS Code e mostra o resultado no painel **Comparar Pastas** do
Explorer.

## Como usar

- **Explorer:** clique com o botão direito numa pasta e escolha **Selecionar para comparar**.
  Depois, clique com o botão direito em outra pasta e escolha **Comparar com a selecionada**.
  Também há **Comparar com pasta...**, que abre um seletor.
- **Paleta de comandos:** `Folder Diff: Comparar pastas...`.

O resultado aparece agrupado:

| Grupo | Clique no arquivo |
|---|---|
| Diferentes | abre o diff lado a lado |
| Só à esquerda / Só à direita | abre o arquivo. Uma pasta que só existe de um lado aparece como uma única entrada. |
| Iguais | oculto por padrão (botão de olho) |

Ações em cada item: **copiar para a direita/esquerda** (arquivo ou pasta inteira), abrir cada
lado e **apagar**, que manda para a lixeira. No topo do painel ficam **atualizar**, **inverter
lados**, **mostrar iguais**, **exportar relatório** (Markdown) e **limpar**. A barra de status
mostra o resumo.

## Configurações

| Chave | Padrão | Descrição |
|---|---|---|
| `folderDiff.exclude` | `.git`, `node_modules`, ... | globs ignorados (`*`, `**`, `?`) |
| `folderDiff.ignoreLineEndings` | `true` | CRLF e LF contam como iguais |
| `folderDiff.ignoreWhitespace` | `false` | ignora espaços no fim das linhas e linhas vazias no fim do arquivo |
| `folderDiff.showIdentical` | `false` | mostra os arquivos iguais |
| `folderDiff.autoRefresh` | `true` | refaz a comparação quando algo muda nos dois lados |
| `folderDiff.confirmCopy` | `true` | confirma antes de sobrescrever |

Arquivos binários são comparados byte a byte. Arquivos acima de 32 MB são comparados em blocos,
sem normalizar o texto.
