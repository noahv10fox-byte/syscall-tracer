# Bench results

Synthetic trace: bench/trace_1m.log

Total syscalls in the trace: 1000000

## Timings

| Paso | Eventos | Tiempo (s) | Memoria máxima (tracemalloc, KB) |
|---|---|---|---|
| Parseo | 1000000 | 5.877 | 154 |
| Análisis | 1000000 | 15.760 | 156 |

## Notes

El límite por defecto de --max-events (2000000) no se persigue: la traza tiene 1000000 syscalls, por lo que el análisis no se trunca.

