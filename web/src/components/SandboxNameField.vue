<script setup lang="ts">
defineProps<{ id: string; required?: boolean; placeholder?: string; disabled?: boolean; error?: string; hint?: string }>()
const name = defineModel<string>({ required: true })
</script>

<template>
  <div class="field">
    <label :for="id">Name <span v-if="!required" class="muted">(optional)</span></label>
    <input :id="id" v-model="name" class="input" :required="required" :placeholder="placeholder"
      autocomplete="off" autocapitalize="off" spellcheck="false" :disabled="disabled" :aria-invalid="!!error"
      :aria-describedby="error || hint ? id + '-hint' : undefined" />
    <span v-if="error || hint" :id="id + '-hint'" :class="error ? 'error' : 'hint'">{{ error || hint }}</span>
  </div>
</template>
