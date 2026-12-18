<script setup lang="ts">
import { ref } from 'vue'
import { refreshMe, useMe } from '../composables/useMe'
import Icon from './Icon.vue'

const { suspended, me } = useMe()
const checking = ref(false)

async function check() {
  checking.value = true
  try {
    await refreshMe()
  } finally {
    checking.value = false
  }
}
</script>

<template>
  <div v-if="suspended" class="suspended" role="alert">
    <Icon name="lock" :size="16" />
    <p>
      <strong>This account is suspended.</strong>
      Calls to {{ me?.tenant ? `tenant ${me.tenant}` : 'its sandboxes' }} are refused and its sandboxes were stopped (their state is saved).
      Ask an administrator to resume it.
    </p>
    <button type="button" class="btn btn-sm" :disabled="checking" @click="check">Check again</button>
  </div>
</template>

<style scoped>
.suspended {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px var(--sp-6);
  border-bottom: 1px solid rgba(255, 95, 86, 0.5);
  background: rgba(255, 95, 86, 0.08);
  color: var(--text);
  font-size: var(--fs-sm);
}
.suspended > svg {
  flex: none;
  color: var(--red);
}
p {
  flex: 1;
  min-width: 0;
}
strong {
  color: var(--red);
}
.btn {
  flex: none;
}
@media (max-width: 900px) {
  .suspended {
    padding: 10px var(--sp-4);
  }
}
</style>
