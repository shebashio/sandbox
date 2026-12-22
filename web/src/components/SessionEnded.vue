<script setup lang="ts">
import { remote } from '../api/target'
import { computed } from 'vue'
import { useMe } from '../composables/useMe'

const { mode, standalone } = useMe()
const hosted = computed(() => mode.value === 'hosted')
const reload = () => window.location.reload()
</script>

<template>
  <main class="ended" aria-labelledby="ended-title">
    <div class="hero" aria-hidden="true" />
    <img src="/sbx.svg" alt="SBX" class="logo" width="159" height="48" />
    <template v-if="hosted">
      <h1 id="ended-title">Not signed in</h1>
      <p>
        You are not signed in, or your account has not been provisioned for Sandbox yet. Sign in again, or ask an
        administrator to give you access.
      </p>
      <a v-if="standalone" class="btn btn-primary" href="/">Sign in again</a>
      <button v-else type="button" class="btn btn-primary" @click="reload">Try again</button>
    </template>
    <template v-else>
      <h1 id="ended-title">Session ended</h1>
      <p v-if="remote">Sign in again on the controller, then reload this tab to return to {{ remote.name }}.</p>
      <p v-else>This browser session is no longer valid. Run <code>sbx web</code> again in your terminal to open a new one.</p>
      <pre v-if="!remote" class="cmd"><span class="muted">$</span> sbx web</pre>
    </template>
  </main>
</template>

<style scoped>
.ended {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-4);
  min-height: 100vh;
  padding: var(--sp-6);
  text-align: center;
  overflow: hidden;
}
.hero {
  position: absolute;
  inset: -20% auto auto 58%;
  width: 360px;
  height: 140vh;
  background: var(--slash);
  opacity: 0.18;
  clip-path: polygon(62% 0, 100% 0, 38% 100%, 0 100%);
  pointer-events: none;
}
.logo {
  width: auto;
  margin-bottom: var(--sp-5);
}
h1 {
  font-size: var(--fs-2xl);
}
p {
  max-width: 440px;
  color: var(--text-2);
}
.cmd {
  margin: var(--sp-2) 0 0;
  padding: 12px 20px;
  border: 1px solid var(--rule-strong);
  border-radius: var(--radius);
  background: var(--panel);
  font-family: var(--font-mono);
}
</style>
