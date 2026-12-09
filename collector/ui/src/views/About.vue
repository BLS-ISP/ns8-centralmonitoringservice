<template>
  <div class="bx--grid bx--grid--full-width bx--no-gutter">
    <div class="collector-page-header">
      <div class="about-brand-header">
        <img
          :src="logoSrc"
          :alt="appName + ' logo'"
          class="about-module-logo"
        />
        <div>
          <h1 class="collector-page-title">{{ appMetadata.name || appName }}</h1>
          <p class="collector-page-subtitle">{{ getApplicationDescription() }}</p>
        </div>
      </div>
    </div>

    <div class="bx--row">
      <div class="bx--col-lg-9 bx--col-md-8 bx--col-sm-4" style="margin-bottom: 1rem">
        <section class="collector-card" aria-labelledby="arch-capabilities-heading">
          <h2 id="arch-capabilities-heading" class="collector-card-title">
            {{ $t("about.architecture_title") }}
          </h2>
          <p class="about-localized-desc">{{ $t("about.description") }}</p>
          <ul class="capability-list">
            <li>{{ $t("about.feature_zero_wan") }}</li>
            <li>{{ $t("about.feature_local_ns8") }}</li>
            <li>{{ $t("about.feature_lan_discovery") }}</li>
            <li>{{ $t("about.feature_wal_resilience") }}</li>
          </ul>
        </section>
      </div>

      <div class="bx--col-lg-7 bx--col-md-8 bx--col-sm-4" style="margin-bottom: 1rem">
        <section class="collector-card" aria-labelledby="meta-heading">
          <h2 id="meta-heading" class="collector-card-title">
            {{ $t("about.title") }}
          </h2>
          <div class="collector-kv-list">
            <div class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.instance") }}</span>
              <span class="collector-kv-value">
                <code>{{ instanceName || appConfig.id }}</code>
              </span>
            </div>

            <div class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.version") }}</span>
              <cv-skeleton-text
                v-if="loadingVersion"
                :width="'5rem'"
              />
              <span v-else class="collector-kv-value">{{ version }}</span>
            </div>

            <div class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.categories") }}</span>
              <span class="collector-kv-value">{{ getCategoriesLabel() }}</span>
            </div>

            <div v-if="appMetadata.source" class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.oci_image") }}</span>
              <span class="collector-kv-value">
                <code>{{ appMetadata.source }}</code>
              </span>
            </div>

            <div
              v-if="appMetadata.authors && appMetadata.authors.length"
              class="collector-kv-row"
            >
              <span class="collector-kv-label">{{ $t("about.authors") }}</span>
              <span class="collector-kv-value about-author-list">
                <span
                  v-for="(author, idx) in appMetadata.authors"
                  :key="idx"
                >
                  <a
                    v-if="author.email"
                    :href="'mailto:' + author.email"
                    class="external-link"
                  >
                    {{ author.name }} &lt;{{ author.email }}&gt;
                  </a>
                  <span v-else>{{ author.name }}</span>
                </span>
              </span>
            </div>

            <div v-if="docsLinks.documentation_url" class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.documentation") }}</span>
              <span class="collector-kv-value">
                <a
                  :href="docsLinks.documentation_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="external-link"
                >
                  <span>{{ $t("about.documentation") }}</span>
                  <Launch20 class="inline-launch-icon" />
                </a>
              </span>
            </div>

            <div v-if="docsLinks.code_url" class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.source_code") }}</span>
              <span class="collector-kv-value">
                <a
                  :href="docsLinks.code_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="external-link"
                >
                  <span>GitHub</span>
                  <Launch20 class="inline-launch-icon" />
                </a>
              </span>
            </div>

            <div v-if="docsLinks.bug_url" class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.report_bug") }}</span>
              <span class="collector-kv-value">
                <a
                  :href="docsLinks.bug_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="external-link"
                >
                  <span>{{ $t("about.report_bug") }}</span>
                  <Launch20 class="inline-launch-icon" />
                </a>
              </span>
            </div>

            <div v-if="docsLinks.relnotes_url" class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.release_notes") }}</span>
              <span class="collector-kv-value">
                <a
                  :href="docsLinks.relnotes_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="external-link"
                >
                  <span>{{ $t("about.release_notes") }}</span>
                  <Launch20 class="inline-launch-icon" />
                </a>
              </span>
            </div>

            <div class="collector-kv-row">
              <span class="collector-kv-label">{{ $t("about.license") }}</span>
              <span class="collector-kv-value">
                <a
                  v-if="docsLinks.terms_url"
                  :href="docsLinks.terms_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="external-link"
                >
                  <span>{{ appConfig.license || "GPL-3.0-or-later" }}</span>
                  <Launch20 class="inline-launch-icon" />
                </a>
                <span v-else>{{ appConfig.license || "GPL-3.0-or-later" }}</span>
              </span>
            </div>
          </div>
        </section>
      </div>
    </div>
  </div>
</template>

<script>
import { mapState } from "vuex";
import {
  PageTitleService,
  TaskService,
  UtilService,
} from "@nethserver/ns8-ui-lib";
import Launch20 from "@carbon/icons-vue/es/launch/20";
import appMetadataJson from "../../public/metadata.json";
import appConfig from "../../public/config.json";

export default {
  name: "About",
  components: {
    Launch20,
  },
  mixins: [TaskService, UtilService, PageTitleService],
  pageTitle() {
    return this.$t("about.title") + " - " + this.appName;
  },
  data() {
    return {
      logoSrc: require("@/assets/module_default_logo.png"),
      appMetadata: appMetadataJson || appConfig,
      appConfig,
      version: appConfig.version || "1.1.1",
      loadingVersion: false,
    };
  },
  computed: {
    ...mapState(["instanceName", "instanceLabel", "core", "appName"]),
    docsLinks() {
      return (this.appMetadata && this.appMetadata.docs) || this.appConfig.docs || {};
    },
  },
  created() {
    if (this.core && this.instanceName) {
      this.listInstalledModules();
    }
  },
  methods: {
    getApplicationDescription() {
      const desc =
        (this.appMetadata && this.appMetadata.description) ||
        this.appConfig.description;
      if (typeof desc === "string") {
        return desc;
      }
      if (desc && typeof desc === "object") {
        const locale =
          (this.$i18n && this.$i18n.locale
            ? String(this.$i18n.locale).slice(0, 2).toLowerCase()
            : "en") || "en";
        return desc[locale] || desc.en || this.$t("about.description");
      }
      return this.$t("about.description");
    },
    getCategoriesLabel() {
      const cats =
        (this.appMetadata && this.appMetadata.categories) ||
        this.appConfig.categories ||
        [];
      if (!Array.isArray(cats) || !cats.length) {
        return "—";
      }
      return cats
        .map((cat) => {
          const i18nKey = "categories." + cat;
          return this.$te(i18nKey) ? this.$t(i18nKey) : cat;
        })
        .join(", ");
    },
    async listInstalledModules() {
      this.loadingVersion = true;
      const taskAction = "list-installed-modules";
      const eventId = this.getUuid();

      (this.core && this.core.$root ? this.core.$root : this.$root).$once(
        `${taskAction}-aborted-${eventId}`,
        (taskError) => {
          this.createErrorNotificationForApp(
            taskError,
            this.$t("error.cannot_retrieve_installed_modules")
          );
          this.loadingVersion = false;
        }
      );
      (this.core && this.core.$root ? this.core.$root : this.$root).$once(
        `${taskAction}-completed-${eventId}`,
        (_taskContext, taskResult) => {
          const output = taskResult && taskResult.output ? taskResult.output : {};
          Object.values(output).forEach((moduleList) => {
            if (Array.isArray(moduleList)) {
              moduleList.forEach((mod) => {
                if (mod && mod.id === this.instanceName && mod.version) {
                  this.version = mod.version;
                }
              });
            }
          });
          this.loadingVersion = false;
        }
      );

      const res = await this.to(
        this.createClusterTaskForApp({
          action: taskAction,
          extra: {
            title: this.$t("action.list-installed-modules"),
            isNotificationHidden: true,
            eventId,
          },
        })
      );
      const err = res[0];
      if (err) {
        this.createErrorNotificationForApp(err, this.$t("task.cannot_create_task"));
        this.loadingVersion = false;
      }
    },
  },
};
</script>
