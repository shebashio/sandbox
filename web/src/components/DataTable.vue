<script setup lang="ts" generic="T">
import type { Column } from './types'

const props = withDefaults(
  defineProps<{
    columns: readonly Column[]
    rows: readonly T[]
    rowKey: (row: T) => string
    rowData?: (row: T) => Record<`data-${string}`, string | undefined>
    label: string
    loading?: boolean
    clickable?: boolean
    selectedKey?: string | null
    skeletonRows?: number
    fill?: boolean
  }>(),
  { loading: false, clickable: false, selectedKey: null, skeletonRows: 6, fill: true },
)
const emit = defineEmits<{ rowClick: [row: T] }>()

function cell(row: T, key: string): string {
  const v = (row as Record<string, unknown>)[key]
  return v === undefined || v === null || v === '' ? '—' : String(v)
}
function onRowKey(e: KeyboardEvent, row: T) {
  if (!props.clickable || e.target !== e.currentTarget) return
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    emit('rowClick', row)
  } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault()
    const tr = e.currentTarget as HTMLElement
    const next = (e.key === 'ArrowDown' ? tr.nextElementSibling : tr.previousElementSibling) as HTMLElement | null
    next?.focus()
  }
}
function onRowClick(e: MouseEvent, row: T) {
  if (!props.clickable) return
  const t = e.target as HTMLElement
  if (t.closest('button, a, input, select, label')) return
  if (window.getSelection()?.toString()) return
  emit('rowClick', row)
}
</script>

<template>
  <div class="table-wrap" :class="{ fill }">
    <table class="table" :aria-busy="loading">
      <caption class="sr-only">{{ label }}</caption>
      <thead>
        <tr>
          <th
            v-for="c in columns"
            :key="c.key"
            scope="col"
            :class="[c.align === 'right' ? 'right' : '', { wide: c.wide }]"
            :style="c.width ? { width: c.width } : undefined"
          >
            <span :class="{ 'sr-only': c.srOnly }">{{ c.label }}</span>
          </th>
        </tr>
      </thead>
      <tbody v-if="loading && rows.length === 0">
        <tr v-for="i in skeletonRows" :key="i" class="skeleton-row">
          <td v-for="(c, j) in columns" :key="c.key" :class="{ wide: c.wide }">
            <span class="skeleton" :style="{ width: `${40 + ((i * 7 + j * 13) % 45)}%` }" />
          </td>
        </tr>
      </tbody>
      <tbody v-else-if="rows.length">
        <tr
          v-for="row in rows"
          :key="rowKey(row)"
          v-bind="rowData?.(row)"
          :class="{ clickable, selected: selectedKey === rowKey(row) }"
          :tabindex="clickable ? 0 : undefined"
          @click="onRowClick($event, row)"
          @keydown="onRowKey($event, row)"
        >
          <td v-for="c in columns" :key="c.key" :class="[c.align === 'right' ? 'right num' : '', { wide: c.wide }]">
            <slot :name="`cell-${c.key}`" :row="row">{{ cell(row, c.key) }}</slot>
          </td>
        </tr>
      </tbody>
    </table>
    <div v-if="!loading && rows.length === 0" class="empty-slot">
      <slot name="empty" />
    </div>
  </div>
</template>

<style scoped>
.table-wrap {
  position: relative;
  overflow: auto;
  border: 1px solid var(--rule);
  border-radius: var(--radius-lg);
  background: var(--panel);
  max-height: 70vh;
}
.table-wrap.fill {
  flex: 0 1 auto;
  min-height: 0;
  max-height: none;
}
.table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: var(--fs-sm);
}
th {
  position: sticky;
  top: 0;
  z-index: 1;
  height: 36px;
  padding: 0 14px;
  background: var(--panel);
  border-bottom: 1px solid var(--rule);
  color: var(--muted);
  font-family: var(--font-head);
  font-weight: 700;
  font-size: var(--fs-xs);
  letter-spacing: 0.06em;
  text-transform: uppercase;
  text-align: left;
  white-space: nowrap;
}
td {
  height: var(--row-h);
  padding: 6px 14px;
  border-bottom: 1px solid var(--rule);
  color: var(--text-2);
  vertical-align: middle;
}
tbody tr:last-child td {
  border-bottom: 0;
}
tr.clickable {
  cursor: pointer;
}
tr.clickable:hover td {
  background: var(--hover);
}
tr.selected td {
  background: var(--selected);
}
tr.clickable:focus-visible {
  box-shadow: none;
}
tr.clickable:focus-visible td {
  background: var(--selected);
}
tr.clickable:focus-visible td:first-child {
  box-shadow: inset 2px 0 0 var(--white);
}
.skeleton-row td {
  height: var(--row-h);
}
.empty-slot:empty {
  display: none;
}
@media (max-width: 1100px) {
  .wide {
    display: none;
  }
}
</style>
