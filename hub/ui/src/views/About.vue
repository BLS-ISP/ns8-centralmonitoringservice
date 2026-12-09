<template>
  <div class="ns-page-content">
    <div class="page-toolbar">
      <h1>{{ $t("about.title") }}</h1>
    </div>

    <section class="section-card">
      <div class="section-card__header">
        <div class="about-header-brand">
          <img
            :src="moduleLogo"
            :alt="moduleMeta.name"
            class="about-module-logo"
          />
          <div>
            <h2 class="section-card__title">{{ moduleMeta.name }}</h2>
            <p class="section-card__subtitle">{{ localizedDescription }}</p>
          </div>
        </div>
        <NsTag kind="blue" :label="formattedVersion" />
      </div>

      <div class="form-grid-2">
        <div>
          <h3 class="form-section-title">{{ $t("about.module_details") }}</h3>
          <p class="mg-bottom-sm">
            <strong>{{ $t("about.instance") }}:</strong>
            <span class="mono-text">{{ instanceName || "-" }}</span>
          </p>
          <p class="mg-bottom-sm">
            <strong>{{ $t("about.version") }}:</strong>
            <span class="mono-text">{{ formattedVersion }}</span>
          </p>
          <p v-if="moduleMeta.upstream_name" class="mg-bottom-sm">
            <strong>{{ $t("about.upstream_name") }}:</strong>
            <span>{{ moduleMeta.upstream_name }}</span>
          </p>
          <p class="mg-bottom-sm">
            <strong>{{ $t("about.oci_source") }}:</strong>
            <span class="mono-text">{{ moduleMeta.source }}</span>
          </p>
          <p class="mg-bottom-sm">
            <strong>{{ $t("about.categories") }}:</strong>
            {{ (moduleMeta.categories || []).join(", ") }}
          </p>
          <p
            v-if="moduleMeta.authors && moduleMeta.authors.length"
            class="mg-bottom-sm"
          >
            <strong>{{ $t("about.authors") }}:</strong>
            <span v-for="(author, idx) in moduleMeta.authors" :key="idx">
              <cv-link v-if="author.email" :href="`mailto:${author.email}`">
                {{ author.name || author.email }}
              </cv-link>
              <span v-else>{{ author.name }}</span>
              <span v-if="idx < moduleMeta.authors.length - 1">, </span>
            </span>
          </p>
        </div>

        <div>
          <h3 class="form-section-title">{{ $t("about.resources") }}</h3>
          <p class="mg-bottom-sm" v-if="moduleDocs.documentation_url">
            <cv-link
              :href="moduleDocs.documentation_url"
              target="_blank"
              rel="noopener noreferrer"
            >
              {{ $t("about.documentation") }}
              <Launch20 />
            </cv-link>
          </p>
          <p class="mg-bottom-sm" v-if="moduleDocs.code_url">
            <cv-link
              :href="moduleDocs.code_url"
              target="_blank"
              rel="noopener noreferrer"
            >
              {{ $t("about.source_code") }}
              <Launch20 />
            </cv-link>
          </p>
          <p class="mg-bottom-sm" v-if="moduleDocs.bug_url">
            <cv-link
              :href="moduleDocs.bug_url"
              target="_blank"
              rel="noopener noreferrer"
            >
              {{ $t("about.report_issue") }}
              <Launch20 />
            </cv-link>
          </p>
          <p class="mg-bottom-sm" v-if="moduleDocs.relnotes_url">
            <cv-link
              :href="moduleDocs.relnotes_url"
              target="_blank"
              rel="noopener noreferrer"
            >
              {{ $t("about.release_notes") }}
              <Launch20 />
            </cv-link>
          </p>
          <p class="mg-bottom-sm" v-if="moduleDocs.terms_url">
            <cv-link
              :href="moduleDocs.terms_url"
              target="_blank"
              rel="noopener noreferrer"
            >
              {{ $t("about.license") }}
              <Launch20 />
            </cv-link>
          </p>
        </div>
      </div>
    </section>
  </div>
</template>

<script>
import { mapState } from "vuex";
import {
  TaskService,
  UtilService,
  PageTitleService,
} from "@nethserver/ns8-ui-lib";
import Launch20 from "@carbon/icons-vue/es/launch/20";
import appMetadata from "../../public/metadata.json";
import appConfig from "../../public/config.json";

export default {
  name: "About",
  components: {
    Launch20,
  },
  mixins: [TaskService, UtilService, PageTitleService],
  pageTitle() {
    return `${this.$t("about.title")} - ${this.appName}`;
  },
  data() {
    return {
      moduleLogo: require("@/assets/module_default_logo.png"),
      appMetadata,
      appConfig,
      installedVersion: "",
      loadingVersion: false,
    };
  },
  computed: {
    ...mapState(["instanceName", "appName", "core"]),
    moduleMeta() {
      return Object.assign({}, this.appConfig || {}, this.appMetadata || {});
    },
    moduleDocs() {
      return Object.assign(
        {},
        (this.appConfig && this.appConfig.docs) || {},
        (this.appMetadata && this.appMetadata.docs) || {}
      );
    },
    formattedVersion() {
      const raw = String(
        this.installedVersion ||
          (this.appConfig && this.appConfig.version) ||
          ""
      ).trim();
      if (!raw) {
        return "-";
      }
      return raw.startsWith("v") ? raw : `v${raw}`;
    },
    localizedDescription() {
      const desc = this.moduleMeta && this.moduleMeta.description;
      if (!desc) {
        return "";
      }
      if (typeof desc === "string") {
        return desc;
      }
      const locale =
        (this.$i18n &&
          this.$i18n.locale &&
          this.$i18n.locale.substring(0, 2).toLowerCase()) ||
        "en";
      return desc[locale] || desc.en || "";
    },
  },
  watch: {
    instanceName: {
      immediate: true,
      handler(val) {
        if (val && this.core) {
          this.loadInstalledVersion();
        }
      },
    },
  },
  methods: {
    async loadInstalledVersion() {
      this.loadingVersion = true;
      const taskAction = "list-installed-modules";
      const eventId = this.getUuid();

      (this.core && this.core.$root ? this.core.$root : this.$root).$once(
        `${taskAction}-aborted-${eventId}`,
        this.loadInstalledVersionAborted
      );
      (this.core && this.core.$root ? this.core.$root : this.$root).$once(
        `${taskAction}-completed-${eventId}`,
        this.loadInstalledVersionCompleted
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
        this.loadingVersion = false;
        this.createErrorNotificationForApp(
          err,
          this.$t("task.cannot_create_task")
        );
      }
    },
    loadInstalledVersionAborted(taskError, taskContext) {
      console.error(`${taskContext.action} aborted`, taskError);
      this.loadingVersion = false;
      this.createErrorNotificationForApp(
        taskError,
        this.$t("error.cannot_retrieve_installed_modules")
      );
    },
    loadInstalledVersionCompleted(taskContext, taskResult) {
      this.loadingVersion = false;
      const output = (taskResult && taskResult.output) || {};
      let foundModule = null;
      Object.values(output).forEach((moduleList) => {
        if (Array.isArray(moduleList)) {
          moduleList.forEach((mod) => {
            if (mod && mod.id === this.instanceName) {
              foundModule = mod;
            }
          });
        }
      });
      if (foundModule && foundModule.version) {
        this.installedVersion = String(foundModule.version);
      }
    },
  },
};
</script>
