<script setup lang="ts">
import { computed } from 'vue'
import { useNow } from '../composables/useNow'
import { absolute, age, relative } from '../lib/format'

const props = withDefaults(defineProps<{ at: Date | null; short?: boolean }>(), { short: false })
const now = useNow()
const text = computed(() => (props.at ? (props.short ? age(props.at, now.value) : relative(props.at, now.value)) : '—'))
</script>

<template>
  <time v-if="at" class="nowrap" :datetime="at.toISOString()" :title="absolute(at)">{{ text }}</time>
  <span v-else class="muted">—</span>
</template>
