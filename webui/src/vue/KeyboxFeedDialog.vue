<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  MiuixButton,
  MiuixCard,
  MiuixIcon,
  MiuixIconButton,
  MiuixProgressIndicator,
  MiuixSwitchPreference,
} from 'miuix-vue'
import { Close } from 'miuix-vue/icons'
import MiuixBottomSheet from './StableBottomSheet.vue'
import { type Cli, type KeyboxFeed, type KeyboxFeedChannel } from '../cli'
import { brandBackground, resolveBrand, type BrandBadge } from '../keybox_brand'
import { afterPaint } from '../app_list/app_list'
import { i18n } from '../i18n'
import { isDev } from '../utils/dev'

const props = defineProps<{ modelValue: boolean, cli: Cli }>()
const emit = defineEmits<{
  'update:modelValue': [open: boolean]
  notify: [message: string, isError?: boolean]
  installed: []
}>()

const feed = ref<KeyboxFeed | null>(null)
const loading = ref(false)
const error = ref('')
const busyId = ref<number | null>(null)
/// Earliest expiry the user is willing to accept, as `YYYY-MM-DD`.
const notBefore = ref('')
const query = ref('')
const sourceFilter = ref('')
const statusFilter = ref('')
const kindFilter = ref('')
const securityFilter = ref('')
const brandFilter = ref('')
const hideExpired = ref(true)
const autoUpdateEnabled = ref(false)
const autoUpdateLoading = ref(false)
const autoUpdateBusy = ref(false)
const openingBrowser = ref(false)
let generation = 0

const title = computed(() => i18n.t('keybox_feed_title'))

const KOWX_SOURCE = 'keybox.kowx712.cc'
const KOWX_SITE_URL = 'https://keybox.kowx712.cc/'

const SOURCE_PLANS: Record<string, string> = {
  'evoker.qzz.io': '1',
  'hq1026.top': '2',
  [KOWX_SOURCE]: '3',
}

function isPlan3(channel: KeyboxFeedChannel): boolean {
  return channel.source === KOWX_SOURCE && !channel.downloadable
}

function sourceLabel(source: string): string {
  const plan = SOURCE_PLANS[source]
  return plan ? i18n.t('keybox_feed_plan', plan) : source
}

function sourceOrder(source: string): number {
  const plan = SOURCE_PLANS[source]
  return plan ? Number.parseInt(plan, 10) : 99
}

function daysLeft(channel: KeyboxFeedChannel): number | null {
  if (channel.expires_at === null) return null
  return Math.ceil((channel.expires_at - Date.now()) / 86_400_000)
}

function isExpired(channel: KeyboxFeedChannel): boolean {
  const left = daysLeft(channel)
  return left !== null && left <= 0
}

function statusGroup(channel: KeyboxFeedChannel): string {
  const status = channel.status.toLowerCase()
  if (status === 'revoked') return 'revoked'
  if (status === 'expired') return 'expired'
  if (status === 'strong' || status === 'valid') return 'usable'
  return 'unknown'
}

function greenRating(channel: KeyboxFeedChannel): 'three' | 'partial' | 'unrated' | null {
  if (channel.green === null) return null
  if (channel.green >= 3) return 'three'
  if (channel.green > 0 || (channel.red ?? 0) > 0) return 'partial'
  return 'unrated'
}

function greenText(channel: KeyboxFeedChannel): string {
  const rating = greenRating(channel)
  if (rating === 'three') return i18n.t('keybox_feed_green_three')
  if (rating === 'partial') {
    return i18n.t('keybox_feed_green_counts', channel.green, channel.red ?? 0)
  }
  if (rating === 'unrated') return i18n.t('keybox_feed_green_unrated')
  return ''
}

function brandBadge(channel: KeyboxFeedChannel): BrandBadge | null {
  return resolveBrand(channel.brand)
}

function brandText(channel: KeyboxFeedChannel): string {
  return brandBadge(channel)?.name ?? i18n.t('keybox_feed_brand_unknown')
}

function brandStyle(channel: KeyboxFeedChannel): Record<string, string> {
  const badge = brandBadge(channel)
  if (!badge) return {}
  return { color: badge.color, backgroundColor: brandBackground(badge.color) }
}

function securityText(channel: KeyboxFeedChannel): string {
  if (channel.security_level === 'tee') return 'TEE'
  if (channel.security_level === 'strongbox') return 'StrongBox'
  return ''
}

function expiryTone(channel: KeyboxFeedChannel): 'error' | 'warning' | 'normal' {
  const left = daysLeft(channel)
  if (left === null) return 'normal'
  if (left <= 0) return 'error'
  return left <= 3 ? 'warning' : 'normal'
}

function expiryText(channel: KeyboxFeedChannel): string {
  if (!channel.expires) return i18n.t('keybox_feed_expiry_unknown')
  const left = daysLeft(channel)
  if (left === null) return channel.expires
  if (left <= 0) return i18n.t('keybox_feed_expired_at', channel.expires)
  return i18n.t('keybox_feed_expires_in', channel.expires, left)
}

const brands = computed<string[]>(() => {
  const values = new Set<string>()
  for (const channel of feed.value?.channels ?? []) {
    if (channel.brand) values.add(channel.brand)
  }
  return [...values].sort((left, right) => left.localeCompare(right))
})

const sources = computed<string[]>(() => {
  const values = new Set<string>()
  for (const channel of feed.value?.channels ?? []) values.add(channel.source)
  return [...values].sort((left, right) => sourceOrder(left) - sourceOrder(right))
})

const hasActiveFilters = computed(() => Boolean(
  query.value.trim() || sourceFilter.value || statusFilter.value
  || kindFilter.value || securityFilter.value || brandFilter.value,
))

function clearFilters(): void {
  query.value = ''
  sourceFilter.value = ''
  statusFilter.value = ''
  kindFilter.value = ''
  securityFilter.value = ''
  brandFilter.value = ''
}

const channels = computed<KeyboxFeedChannel[]>(() => {
  const all = feed.value?.channels ?? []
  const keyword = query.value.trim().toLowerCase()
  return all.filter(channel => {
    if (hideExpired.value && isExpired(channel)) return false
    if (notBefore.value && channel.expires_date && channel.expires_date < notBefore.value) return false
    if (statusFilter.value && statusGroup(channel) !== statusFilter.value) return false
    if (kindFilter.value === 'rkp' && !channel.rkp) return false
    if (kindFilter.value === 'hardware' && channel.rkp) return false
    if (securityFilter.value && channel.security_level !== securityFilter.value) return false
    if (sourceFilter.value && channel.source !== sourceFilter.value) return false
    if (brandFilter.value && channel.brand !== brandFilter.value) return false
    if (keyword) {
      const haystack = [
        channel.name, channel.brand, channel.sha256, channel.source,
        sourceLabel(channel.source), channel.status, channel.serial, channel.security_level,
      ]
      if (!haystack.some(value => value.toLowerCase().includes(keyword))) return false
    }
    return true
  })
})

const hiddenByFilter = computed(() => (feed.value?.channels.length ?? 0) - channels.value.length)
const hasPlan3 = computed(() => channels.value.some(isPlan3))

async function load(): Promise<void> {
  const current = ++generation
  feed.value = null
  error.value = ''
  loading.value = true
  try {
    await afterPaint()
    const value: KeyboxFeed = isDev()
      ? { host: 'feed.invalid', updated: '', stale: false, channels: [] }
      : await props.cli.fetchKeyboxFeed()
    if (current !== generation || !props.modelValue) return
    feed.value = value
  } catch (reason) {
    if (current === generation) error.value = reason instanceof Error ? reason.message : String(reason)
  } finally {
    if (current === generation) loading.value = false
  }
}

async function loadAutoUpdateSetting(): Promise<void> {
  if (isDev()) return
  autoUpdateLoading.value = true
  try {
    autoUpdateEnabled.value = await props.cli.getAutoKeyboxUpdate()
  } catch (reason) {
    emit('notify', reason instanceof Error ? reason.message : String(reason), true)
  } finally {
    autoUpdateLoading.value = false
  }
}

async function setAutoUpdate(enabled: boolean): Promise<void> {
  if (autoUpdateBusy.value || isDev()) return
  autoUpdateBusy.value = true
  try {
    await props.cli.setAutoKeyboxUpdate(enabled)
    autoUpdateEnabled.value = enabled
    emit('notify', i18n.t(enabled
      ? 'keybox_feed_auto_update_enabled'
      : 'keybox_feed_auto_update_disabled'))
  } catch (reason) {
    emit('notify', reason instanceof Error ? reason.message : String(reason), true)
  } finally {
    autoUpdateBusy.value = false
  }
}

async function install(channel: KeyboxFeedChannel): Promise<void> {
  if (busyId.value !== null || isDev() || !channel.downloadable) return
  busyId.value = channel.id
  try {
    await afterPaint()
    const result = await props.cli.installKeyboxFromFeed(channel.id)
    emit('notify', i18n.t('prompt_keybox_replaced'))
    emit('installed')
    requestClose()
    void result
  } catch (reason) {
    emit('notify', reason instanceof Error ? reason.message : String(reason), true)
  } finally {
    busyId.value = null
  }
}

async function openSite(): Promise<void> {
  if (openingBrowser.value || isDev()) return
  openingBrowser.value = true
  try {
    await props.cli.openBrowser(KOWX_SITE_URL)
  } catch (reason) {
    emit('notify', reason instanceof Error ? reason.message : String(reason), true)
  } finally {
    openingBrowser.value = false
  }
}

async function copySiteUrl(): Promise<void> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(KOWX_SITE_URL)
    } else {
      const field = document.createElement('textarea')
      field.value = KOWX_SITE_URL
      field.setAttribute('readonly', '')
      field.style.position = 'fixed'
      field.style.opacity = '0'
      document.body.appendChild(field)
      field.select()
      const copied = document.execCommand('copy')
      field.remove()
      if (!copied) throw new Error('Clipboard unavailable')
    }
    emit('notify', i18n.t('keybox_feed_link_copied'))
  } catch {
    emit('notify', i18n.t('keybox_feed_copy_failed'), true)
  }
}

function requestClose(): boolean {
  if (busyId.value !== null) return false
  emit('update:modelValue', false)
  return true
}

defineExpose({ busy: computed(() => busyId.value !== null), requestClose })

watch(() => props.modelValue, open => {
  if (open) {
    notBefore.value = ''
    query.value = ''
    sourceFilter.value = ''
    statusFilter.value = ''
    kindFilter.value = ''
    securityFilter.value = ''
    brandFilter.value = ''
    void load()
    void loadAutoUpdateSetting()
  } else {
    generation++
  }
}, { immediate: true })
</script>

<template>
  <MiuixBottomSheet :model-value="modelValue" :title="title" :close-on-click-modal="busyId === null"
    :allow-dismiss="busyId === null"
    @update:model-value="value => { if (!value) requestClose() }">
    <template #start-action>
      <MiuixIconButton :disabled="busyId !== null" :aria-label="i18n.t('functional_button_cancel')"
        @click="requestClose()">
        <MiuixIcon :icon="Close" />
      </MiuixIconButton>
    </template>
    <div class="keybox-feed" :aria-busy="loading || busyId !== null">
      <p class="keybox-feed-note">{{ i18n.t('keybox_feed_desc') }}</p>

      <MiuixCard press-feedback="none">
        <MiuixSwitchPreference :model-value="autoUpdateEnabled"
          :disabled="autoUpdateLoading || autoUpdateBusy || isDev()"
          :title="i18n.t('keybox_feed_auto_update')"
          :summary="i18n.t('keybox_feed_auto_update_desc')"
          @update:model-value="setAutoUpdate" />
      </MiuixCard>

      <div class="keybox-feed-search-row">
        <input v-model="query" type="search" class="keybox-feed-search"
          :placeholder="i18n.t('keybox_feed_search')" :aria-label="i18n.t('keybox_feed_search')"
          :disabled="busyId !== null">
      </div>

      <div class="keybox-feed-filters">
        <div class="keybox-feed-filter-row">
          <span class="keybox-feed-filter-label">{{ i18n.t('keybox_feed_filter_status') }}</span>
          <div class="keybox-feed-chips">
            <button type="button" class="keybox-feed-chip" :class="{ active: statusFilter === '' }"
              @click="statusFilter = ''">{{ i18n.t('keybox_feed_all') }}</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: statusFilter === 'usable' }"
              @click="statusFilter = 'usable'">{{ i18n.t('keybox_feed_status_usable') }}</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: statusFilter === 'expired' }"
              @click="statusFilter = 'expired'">{{ i18n.t('keybox_feed_status_expired') }}</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: statusFilter === 'revoked' }"
              @click="statusFilter = 'revoked'">{{ i18n.t('keybox_feed_status_revoked') }}</button>
          </div>
        </div>
        <div class="keybox-feed-filter-row">
          <span class="keybox-feed-filter-label">{{ i18n.t('keybox_feed_filter_kind') }}</span>
          <div class="keybox-feed-chips">
            <button type="button" class="keybox-feed-chip" :class="{ active: kindFilter === '' }"
              @click="kindFilter = ''">{{ i18n.t('keybox_feed_all') }}</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: kindFilter === 'rkp' }"
              @click="kindFilter = 'rkp'">RKP</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: kindFilter === 'hardware' }"
              @click="kindFilter = 'hardware'">{{ i18n.t('keybox_feed_kind_hardware') }}</button>
          </div>
        </div>
        <div class="keybox-feed-filter-row">
          <span class="keybox-feed-filter-label">{{ i18n.t('keybox_feed_filter_security') }}</span>
          <div class="keybox-feed-chips">
            <button type="button" class="keybox-feed-chip" :class="{ active: securityFilter === '' }"
              @click="securityFilter = ''">{{ i18n.t('keybox_feed_all') }}</button>
            <button type="button" class="keybox-feed-chip" :class="{ active: securityFilter === 'tee' }"
              @click="securityFilter = 'tee'">TEE</button>
            <button type="button" class="keybox-feed-chip"
              :class="{ active: securityFilter === 'strongbox' }"
              @click="securityFilter = 'strongbox'">StrongBox</button>
          </div>
        </div>
        <div v-if="sources.length > 1" class="keybox-feed-filter-row">
          <span class="keybox-feed-filter-label">{{ i18n.t('keybox_feed_filter_source') }}</span>
          <div class="keybox-feed-chips">
            <button type="button" class="keybox-feed-chip" :class="{ active: sourceFilter === '' }"
              @click="sourceFilter = ''">{{ i18n.t('keybox_feed_all') }}</button>
            <button v-for="source in sources" :key="source" type="button" class="keybox-feed-chip"
              :class="{ active: sourceFilter === source }" @click="sourceFilter = source">{{ sourceLabel(source) }}</button>
          </div>
        </div>
        <div v-if="brands.length > 1" class="keybox-feed-filter-row">
          <span class="keybox-feed-filter-label">{{ i18n.t('keybox_feed_filter_brand') }}</span>
          <select v-model="brandFilter" class="keybox-feed-select" :disabled="busyId !== null"
            :aria-label="i18n.t('keybox_feed_filter_brand')">
            <option value="">{{ i18n.t('keybox_feed_brand_all') }}</option>
            <option v-for="brand in brands" :key="brand" :value="brand">{{ brand }}</option>
          </select>
        </div>
        <MiuixButton v-if="hasActiveFilters" :disabled="busyId !== null" @click="clearFilters">
          {{ i18n.t('keybox_feed_clear_filters') }}
        </MiuixButton>
      </div>

      <div class="keybox-feed-toolbar">
        <label class="keybox-feed-date">
          <span>{{ i18n.t('keybox_feed_not_before') }}</span>
          <input v-model="notBefore" type="date" :disabled="loading || busyId !== null">
        </label>
        <MiuixButton v-if="notBefore" :disabled="busyId !== null" @click="notBefore = ''">
          {{ i18n.t('keybox_feed_clear_date') }}
        </MiuixButton>
      </div>

      <MiuixCard press-feedback="none">
        <MiuixSwitchPreference :model-value="hideExpired" :disabled="busyId !== null"
          :title="i18n.t('keybox_feed_hide_expired')"
          :summary="i18n.t('keybox_feed_hide_expired_desc')"
          @update:model-value="value => { hideExpired = value }" />
      </MiuixCard>

      <MiuixProgressIndicator v-if="loading && !feed" type="circular" :size="30" />

      <template v-if="feed">
        <p class="keybox-feed-meta">
          {{ feed.updated || i18n.t('keybox_feed_updated_unknown') }}
          <span v-if="feed.stale"> · {{ i18n.t('keybox_feed_stale') }}</span>
          <span v-if="channels.length !== feed.channels.length">
            · {{ i18n.t('keybox_feed_matched', channels.length, feed.channels.length) }}
          </span>
        </p>

        <div v-if="hasPlan3" class="keybox-feed-plan3">
          <p class="keybox-feed-note">{{ i18n.t('keybox_feed_not_downloadable') }}</p>
          <div class="keybox-feed-plan3-row">
            <span class="keybox-feed-plan3-url">{{ KOWX_SITE_URL }}</span>
            <div class="keybox-feed-plan3-actions">
              <MiuixButton :disabled="openingBrowser || isDev()" @click="openSite">
                {{ i18n.t('keybox_feed_open_browser') }}
              </MiuixButton>
              <MiuixButton @click="copySiteUrl">
                {{ i18n.t('keybox_feed_copy_link') }}
              </MiuixButton>
            </div>
          </div>
        </div>

        <MiuixCard v-for="channel in channels" :key="channel.id" press-feedback="none">
          <div class="keybox-feed-row">
            <div class="keybox-feed-row-main">
              <strong>{{ channel.name || i18n.t('keybox_feed_unnamed', channel.id) }}</strong>
              <div class="keybox-feed-row-badges">
                <span class="keybox-feed-brand" :style="brandStyle(channel)">{{ brandText(channel) }}</span>
                <span v-if="greenRating(channel)" class="keybox-feed-rating"
                  :data-tone="greenRating(channel)">{{ greenText(channel) }}</span>
              </div>
              <span class="keybox-feed-sub">
                {{ channel.rkp ? 'RKP' : i18n.t('keybox_feed_kind_hardware') }}
                <template v-if="securityText(channel)"> · {{ securityText(channel) }}</template>
                <template v-if="channel.serial"> · {{ channel.serial }}</template>
                · {{ sourceLabel(channel.source) }} · {{ channel.status }}
              </span>
              <span class="keybox-feed-expiry" :data-tone="expiryTone(channel)">
                {{ expiryText(channel) }}
              </span>
              <span v-if="channel.incomplete" class="keybox-feed-warn">
                {{ i18n.t('keybox_feed_incomplete') }}
              </span>
            </div>
            <MiuixButton v-if="channel.downloadable" class="keybox-feed-action" type="primary"
              :disabled="busyId !== null || isDev()" @click="install(channel)">
              <MiuixProgressIndicator v-if="busyId === channel.id" type="circular" :size="18" />
              {{ i18n.t('keybox_feed_install') }}
            </MiuixButton>
            <MiuixButton v-else-if="isPlan3(channel)" class="keybox-feed-action"
              :disabled="openingBrowser || isDev()" @click="openSite">
              {{ i18n.t('keybox_feed_open_browser') }}
            </MiuixButton>
            <span v-else class="keybox-feed-note">{{ i18n.t('keybox_feed_not_downloadable') }}</span>
          </div>
        </MiuixCard>

        <p v-if="!channels.length" class="keybox-feed-note">
          {{ feed.channels.length ? i18n.t('keybox_feed_filtered_all', hiddenByFilter) : i18n.t('keybox_feed_empty') }}
        </p>
        <p v-else-if="hiddenByFilter > 0" class="keybox-feed-note">
          {{ i18n.t('keybox_feed_filtered_some', hiddenByFilter) }}
        </p>

        <MiuixButton :disabled="loading || busyId !== null" @click="load">
          {{ i18n.t('keybox_feed_refresh') }}
        </MiuixButton>
      </template>

      <p v-if="error" role="alert" class="keybox-feed-error">{{ error }}</p>
      <MiuixButton v-if="error && !feed" :disabled="loading" @click="load">
        {{ i18n.t('functional_button_retry') }}
      </MiuixButton>
    </div>
  </MiuixBottomSheet>
</template>

<style scoped>
.keybox-feed { display: grid; gap: 12px; padding: 0 4px 24px; }
.keybox-feed-search-row { display: flex; }
.keybox-feed-search {
  box-sizing: border-box;
  width: 100%;
  min-height: 44px;
  padding: 8px 14px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 14px;
  background: var(--m-color-surface-container);
  color: inherit;
  font: inherit;
}
.keybox-feed-filters { display: grid; gap: 8px; justify-items: start; }
.keybox-feed-filter-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.keybox-feed-filter-label {
  flex: none;
  min-width: 34px;
  color: var(--m-color-on-surface-variant-summary);
  font-size: 12.5px;
}
.keybox-feed-chips { display: flex; gap: 8px; flex-wrap: wrap; min-width: 0; }
.keybox-feed-chip {
  min-height: 32px;
  padding: 4px 12px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 999px;
  background: transparent;
  color: inherit;
  font: inherit;
  font-size: 13px;
}
.keybox-feed-chip.active {
  border-color: transparent;
  background: color-mix(in srgb, var(--m-color-primary) 14%, transparent);
  color: var(--m-color-primary);
}
.keybox-feed-select {
  box-sizing: border-box;
  min-height: 36px;
  padding: 6px 10px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 12px;
  background: var(--m-color-surface-container);
  color: inherit;
  font: inherit;
  font-size: 13px;
}
.keybox-feed-note {
  margin: 0;
  color: var(--m-color-on-surface-variant-summary);
  font-size: 13px;
  line-height: 1.55;
}
.keybox-feed-meta { margin: 0; color: var(--m-color-on-surface-variant-summary); font-size: 12.5px; }
.keybox-feed-toolbar { display: flex; align-items: end; gap: 12px; flex-wrap: wrap; }
.keybox-feed-date { display: grid; gap: 6px; font-size: 13px; }
.keybox-feed-date input {
  box-sizing: border-box;
  min-height: 44px;
  padding: 8px 12px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 14px;
  background: var(--m-color-surface-container);
  color: inherit;
  font: inherit;
}
.keybox-feed-plan3 {
  display: grid;
  gap: 8px;
  padding: 12px 14px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 14px;
  background: var(--m-color-surface-container);
}
.keybox-feed-plan3-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.keybox-feed-plan3-url {
  flex: 1 1 180px;
  min-width: 0;
  color: var(--m-color-primary);
  font-size: 12.5px;
  overflow-wrap: anywhere;
  user-select: all;
  -webkit-user-select: all;
}
.keybox-feed-plan3-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.keybox-feed-row { display: flex; align-items: flex-start; gap: 12px; padding: 16px; }
.keybox-feed-row > .keybox-feed-note { flex: none; max-width: 40%; }
.keybox-feed-row-main {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
  min-width: 0;
  flex: 1;
}
.keybox-feed-row-main strong { overflow-wrap: anywhere; }
.keybox-feed-row-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  max-width: 100%;
}
.keybox-feed-brand {
  display: inline-flex;
  align-items: center;
  min-height: 22px;
  padding: 2px 9px;
  border: 1px solid var(--m-color-outline-variant);
  border-radius: 999px;
  background: rgba(96, 125, 139, 0.16);
  color: var(--m-color-on-surface-variant-summary);
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}
.keybox-feed-action { flex: none; width: 96px; padding-inline: 8px; margin-top: 2px; font-size: 12.5px; }
.keybox-feed-rating {
  display: inline-flex;
  align-items: center;
  min-height: 22px;
  padding: 2px 9px;
  border-radius: 999px;
  background: rgba(96, 125, 139, 0.14);
  color: var(--m-color-on-surface-variant-summary);
  font-size: 11.5px;
  font-weight: 600;
  white-space: nowrap;
}
.keybox-feed-rating[data-tone='three'] { background: rgba(46, 125, 50, 0.14); color: #2e7d32; }
.keybox-feed-rating[data-tone='partial'] { background: rgba(178, 106, 0, 0.16); color: #b26a00; }
.keybox-feed-sub {
  display: block;
  color: var(--m-color-on-surface-variant-summary);
  font-size: 12.5px;
  line-height: 1.45;
  overflow-wrap: anywhere;
}
.keybox-feed-expiry { font-size: 12.5px; color: var(--m-color-on-surface-variant-summary); }
.keybox-feed-expiry[data-tone='warning'] { color: var(--m-color-warning, #b26a00); }
.keybox-feed-expiry[data-tone='error'] { color: var(--m-color-error); }
.keybox-feed-warn { font-size: 12.5px; color: var(--m-color-error); }
.keybox-feed-error { margin: 0; color: var(--m-color-error); overflow-wrap: anywhere; }
</style>
