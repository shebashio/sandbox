export interface Column {
  key: string
  label: string
  align?: 'left' | 'right'
  /** CSS width, e.g. '120px' or '30%'. */
  width?: string
  /** Hide on narrow screens. */
  wide?: boolean
  /** Visually hidden header text (e.g. an actions column). */
  srOnly?: boolean
}

export interface TabDef {
  id: string
  label: string
  count?: number | undefined
}

export interface FieldRow {
  label: string
  value: string
  mono?: boolean
  title?: string
}
