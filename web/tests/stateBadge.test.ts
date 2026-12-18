import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { ALL_STATES, type State } from '../src/api/types'
import StateBadge from '../src/components/StateBadge.vue'

const EXPECTED: Record<State, { label: string; tone: string }> = {
  STATE_UNSPECIFIED: { label: 'unknown', tone: 'state-unknown' },
  STATE_CREATED: { label: 'created', tone: 'state-idle' },
  STATE_STARTING: { label: 'starting', tone: 'state-pending' },
  STATE_RUNNING: { label: 'running', tone: 'state-running' },
  STATE_STOPPING: { label: 'stopping', tone: 'state-pending' },
  STATE_STOPPED: { label: 'stopped', tone: 'state-idle' },
  STATE_ERROR: { label: 'error', tone: 'state-error' },
}

describe('StateBadge', () => {
  it.each(ALL_STATES)('renders %s', (state) => {
    const w = mount(StateBadge, { props: { state } })
    expect(w.text()).toBe(EXPECTED[state].label)
    expect(w.classes()).toContain(EXPECTED[state].tone)
    expect(w.attributes('data-state')).toBe(state)
  })

  it('treats a missing state (proto3 default) as unspecified', () => {
    const w = mount(StateBadge, { props: {} })
    expect(w.text()).toBe('unknown')
  })

  it('shows an in-flight action instead of the state', () => {
    const w = mount(StateBadge, { props: { state: 'STATE_RUNNING', busy: 'stopping' } })
    expect(w.text()).toBe('stopping')
    expect(w.classes()).toContain('state-pending')
  })

  it('uses the accent only for running', () => {
    const tones = ALL_STATES.map((s) => mount(StateBadge, { props: { state: s } }).classes())
    expect(tones.filter((c) => c.includes('state-running'))).toHaveLength(1)
  })
})
