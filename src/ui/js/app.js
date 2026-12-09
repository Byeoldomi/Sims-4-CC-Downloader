/**
 * Sims 4 CC Downloader 프론트엔드 애플리케이션 스크립트.
 * pywebview 브릿지(window.pywebview.api)와 통신하여 Mods 폴더 설정,
 * CC 수동 등록, 무드렛 상태·유형 필터링 및 실시간 보안 다운로드를 처리합니다.
 */

(function () {
  "use strict";

  const CATEGORY_LABELS = {
    hair: "헤어",
    clothes: "의상",
    makeup: "메이크업",
    furniture: "가구",
    build: "건축",
    etc: "기타",
  };

  const MOODLET_META = {
    pending: {
      label: "대기",
      icon: '<svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.6"/><path d="M8 5.2v2.8l2 1.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
    },
    downloading: {
      label: "진행중",
      icon: '<svg viewBox="0 0 16 16" class="icon-sm spin-svg" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.8" stroke-dasharray="22 12" stroke-linecap="round"/></svg>',
    },
    completed: {
      label: "완료",
      icon: '<svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5.8" stroke="currentColor" stroke-width="1.6"/><path d="M5.4 8.2 7.2 10l3.6-3.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    },
    blocked: {
      label: "보안차단",
      icon: '<svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true"><path d="M8 2.2 13.4 4.5v3.4c0 3.1-2.2 5.4-5.4 6.1-3.2-.7-5.4-3-5.4-6.1V4.5L8 2.2Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M6.2 6.2 9.8 9.8M9.8 6.2 6.2 9.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    },
    failed: {
      label: "실패",
      icon: '<svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5.8" stroke="currentColor" stroke-width="1.6"/><path d="M8 5v3.5M8 10.8h.01" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
    },
  };

  const state = {
    allItems: [],
    activeStatus: "all",
    activeCategory: "all",
    activeDownloads: new Set(),
  };

  // DOM 요소 참조
  const el = {
    modsPathBadge: document.getElementById("modsPathBadge"),
    modsPathText: document.getElementById("modsPathText"),
    selectModsBtn: document.getElementById("selectModsBtn"),
    registerForm: document.getElementById("ccRegisterForm"),
    registerSubmitBtn: document.getElementById("registerSubmitBtn"),
    statusFilterGroup: document.getElementById("statusFilterGroup"),
    categoryFilterGroup: document.getElementById("categoryFilterGroup"),
    ccTableBody: document.getElementById("ccTableBody"),
    emptyState: document.getElementById("emptyState"),
    visibleCountBadge: document.getElementById("visibleCountBadge"),
    refreshListBtn: document.getElementById("refreshListBtn"),
    toastContainer: document.getElementById("toastContainer"),
  };

  function getApi() {
    if (window.pywebview && window.pywebview.api) {
      return window.pywebview.api;
    }
    return null;
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, mood = "inspired") {
    const toast = document.createElement("div");
    toast.className = `toast toast--${mood}`;
    toast.textContent = message;
    el.toastContainer.appendChild(toast);

    window.setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  function updateModsPathUI(pathValue) {
    const trimmed = (pathValue || "").trim();
    if (trimmed) {
      el.modsPathBadge.classList.remove("path-badge--unset");
      el.modsPathBadge.classList.add("path-badge--set");
      el.modsPathText.textContent = trimmed;
      el.modsPathBadge.title = trimmed;
    } else {
      el.modsPathBadge.classList.remove("path-badge--set");
      el.modsPathBadge.classList.add("path-badge--unset");
      el.modsPathText.textContent = "Mods 폴더를 지정해 주세요";
      el.modsPathBadge.title = "심즈 4 Mods 폴더가 아직 설정되지 않았습니다.";
    }
  }

  function updateStatusCounts() {
    const counts = {
      all: state.allItems.length,
      pending: 0,
      downloading: 0,
      completed: 0,
      blocked: 0,
      failed: 0,
    };

    for (const item of state.allItems) {
      if (Object.prototype.hasOwnProperty.call(counts, item.status)) {
        counts[item.status] += 1;
      }
    }

    const countBadges = document.querySelectorAll("[data-count-status]");
    countBadges.forEach((badge) => {
      const key = badge.getAttribute("data-count-status");
      if (key && Object.prototype.hasOwnProperty.call(counts, key)) {
        badge.textContent = String(counts[key]);
      }
    });
  }

  function getFilteredItems() {
    return state.allItems.filter((item) => {
      const statusMatch =
        state.activeStatus === "all" || item.status === state.activeStatus;
      const categoryMatch =
        state.activeCategory === "all" || item.category === state.activeCategory;
      return statusMatch && categoryMatch;
    });
  }

  function buildDownloadButtonHtml(item) {
    const isRunning =
      item.status === "downloading" || state.activeDownloads.has(item.id);
    if (isRunning) {
      return `
        <button type="button" class="pill-btn pill-btn--focused pill-btn--sm" disabled>
          <svg viewBox="0 0 16 16" class="icon-sm spin-svg" fill="none" aria-hidden="true">
            <circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.8" stroke-dasharray="22 12" stroke-linecap="round"/>
          </svg>
          <span>검증 중</span>
        </button>
      `;
    }

    const isDone = item.status === "completed";
    const btnClass = isDone ? "pill-btn--happy" : "pill-btn--inspired";
    const label = isDone ? "다시 받기" : "다운로드";

    return `
      <button type="button" class="pill-btn ${btnClass} pill-btn--sm js-download-btn" data-item-id="${item.id}">
        <svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true">
          <path d="M8 2.8v6.8M5.4 7.4 8 10l2.6-2.6M3 12.6h10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <span>${label}</span>
      </button>
    `;
  }

  function renderTable() {
    updateStatusCounts();
    const filtered = getFilteredItems();
    el.visibleCountBadge.textContent = `${filtered.length}개`;

    if (filtered.length === 0) {
      el.ccTableBody.innerHTML = "";
      el.emptyState.hidden = false;
      return;
    }

    el.emptyState.hidden = true;
    const rowsHtml = filtered
      .map((item) => {
        const statusKey = Object.prototype.hasOwnProperty.call(
          MOODLET_META,
          item.status
        )
          ? item.status
          : "pending";
        const moodlet = MOODLET_META[statusKey];
        const categoryLabel = CATEGORY_LABELS[item.category] || item.category || "기타";
        const subFolderHtml = item.sub_folder
          ? `<span class="cc-subfolder">하위 폴더: ${escapeHtml(item.sub_folder)}</span>`
          : "";
        const safeUrl = escapeHtml(item.download_url);

        return `
          <tr data-row-id="${item.id}">
            <td>
              <div class="cc-name-cell">
                <span class="cc-title">${escapeHtml(item.name)}</span>
                ${subFolderHtml}
              </div>
            </td>
            <td>
              <span class="creator-chip">${escapeHtml(item.creator_name || "미상")}</span>
            </td>
            <td>
              <span class="link-text" title="${safeUrl}">${safeUrl}</span>
            </td>
            <td>
              <span class="category-badge">${escapeHtml(categoryLabel)}</span>
            </td>
            <td>
              <span class="moodlet-badge moodlet-badge--${statusKey}">
                ${moodlet.icon}
                <span>${moodlet.label}</span>
              </span>
            </td>
            <td class="col-action">
              ${buildDownloadButtonHtml(item)}
            </td>
          </tr>
        `;
      })
      .join("");

    el.ccTableBody.innerHTML = rowsHtml;
  }

  async function loadSettings() {
    const api = getApi();
    if (!api) return;

    const res = await api.get_settings();
    if (res && res.ok && res.data) {
      updateModsPathUI(res.data.mods_folder_path);
    }
  }

  async function loadCcItems() {
    const api = getApi();
    if (!api) return;

    const res = await api.list_cc_items("all", "all");
    if (res && res.ok && Array.isArray(res.data)) {
      state.allItems = res.data;
      renderTable();
    } else if (res && !res.ok) {
      showToast(res.message || "목록을 불러오지 못했습니다.", "uncomfortable");
    }
  }

  async function handleSelectModsFolder() {
    const api = getApi();
    if (!api) {
      showToast("백엔드 브릿지가 아직 준비되지 않았습니다.", "uncomfortable");
      return;
    }

    el.selectModsBtn.disabled = true;
    try {
      const res = await api.select_mods_folder();
      if (res && res.ok && res.data) {
        updateModsPathUI(res.data.mods_folder_path);
        if (res.data.selected) {
          showToast(res.message || "Mods 폴더가 설정되었습니다.", "happy");
        }
      } else {
        showToast((res && res.message) || "폴더 선택에 실패했습니다.", "uncomfortable");
      }
    } finally {
      el.selectModsBtn.disabled = false;
    }
  }

  async function handleRegisterSubmit(event) {
    event.preventDefault();
    const api = getApi();
    if (!api) {
      showToast("백엔드 브릿지가 아직 준비되지 않았습니다.", "uncomfortable");
      return;
    }

    const formData = new FormData(el.registerForm);
    const name = String(formData.get("name") || "").trim();
    const creatorName = String(formData.get("creator_name") || "").trim();
    const sourceUrl = String(formData.get("source_url") || "").trim();
    const downloadUrl = String(formData.get("download_url") || "").trim();
    const category = String(formData.get("category") || "etc").trim();
    const subFolder = String(formData.get("sub_folder") || "").trim();

    if (!name || !creatorName || !sourceUrl || !downloadUrl) {
      showToast("필수 항목(CC 이름, 제작자, 배포글 URL, 다운로드 URL)을 입력해 주세요.", "uncomfortable");
      return;
    }

    el.registerSubmitBtn.disabled = true;
    try {
      const res = await api.register_cc_item(
        name,
        creatorName,
        sourceUrl,
        downloadUrl,
        category,
        subFolder
      );
      if (res && res.ok) {
        el.registerForm.reset();
        showToast(res.message || "CC 항목이 등록되었습니다.", "happy");
        await loadCcItems();
      } else {
        showToast((res && res.message) || "CC 등록에 실패했습니다.", "uncomfortable");
      }
    } finally {
      el.registerSubmitBtn.disabled = false;
    }
  }

  async function handleDownloadItem(itemId) {
    const api = getApi();
    if (!api) {
      showToast("백엔드 브릿지가 아직 준비되지 않았습니다.", "uncomfortable");
      return;
    }

    if (state.activeDownloads.has(itemId)) {
      return;
    }

    // 1. 즉시 집중(downloading) 상태로 UI 실시간 갱신
    state.activeDownloads.add(itemId);
    const targetItem = state.allItems.find((item) => item.id === itemId);
    if (targetItem) {
      targetItem.status = "downloading";
      renderTable();
    }
    showToast("보안 검증 및 격리 다운로드를 시작합니다.", "focused");

    try {
      // 2. 백엔드 3중 보안 다운로드 파이프라인 호출
      const res = await api.download_cc_item(itemId);
      const updatedItem = res && res.data && res.data.item ? res.data.item : null;

      if (updatedItem) {
        const index = state.allItems.findIndex((item) => item.id === itemId);
        if (index !== -1) {
          state.allItems[index] = updatedItem;
        }
      } else if (targetItem && res && res.data && res.data.status) {
        targetItem.status = res.data.status;
      }

      // 3. 결과에 따라 행복(completed) 또는 불편·분노(failed/blocked) 알림
      if (res && res.ok) {
        showToast(res.message || "다운로드 및 보안 검증이 완료되었습니다.", "happy");
      } else {
        showToast(
          (res && res.message) || "보안 검증 차단 또는 다운로드 실패가 발생했습니다.",
          "uncomfortable"
        );
      }
    } catch (error) {
      if (targetItem) {
        targetItem.status = "failed";
      }
      showToast(`다운로드 요청 중 오류가 발생했습니다: ${error}`, "uncomfortable");
    } finally {
      state.activeDownloads.delete(itemId);
      renderTable();
    }
  }

  function bindEvents() {
    el.selectModsBtn.addEventListener("click", handleSelectModsFolder);
    el.registerForm.addEventListener("submit", handleRegisterSubmit);
    el.refreshListBtn.addEventListener("click", () => {
      loadCcItems();
    });

    el.statusFilterGroup.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-status]");
      if (!btn) return;

      state.activeStatus = btn.getAttribute("data-status") || "all";
      el.statusFilterGroup
        .querySelectorAll(".filter-pill")
        .forEach((pill) => pill.classList.remove("is-active"));
      btn.classList.add("is-active");
      renderTable();
    });

    el.categoryFilterGroup.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-category]");
      if (!btn) return;

      state.activeCategory = btn.getAttribute("data-category") || "all";
      el.categoryFilterGroup
        .querySelectorAll(".filter-pill")
        .forEach((pill) => pill.classList.remove("is-active"));
      btn.classList.add("is-active");
      renderTable();
    });

    el.ccTableBody.addEventListener("click", (event) => {
      const btn = event.target.closest(".js-download-btn");
      if (!btn) return;

      const itemId = Number(btn.getAttribute("data-item-id"));
      if (Number.isInteger(itemId) && itemId > 0) {
        handleDownloadItem(itemId);
      }
    });
  }

  async function bootstrap() {
    bindEvents();
    await loadSettings();
    await loadCcItems();
  }

  if (window.pywebview) {
    bootstrap();
  } else {
    window.addEventListener("pywebviewready", bootstrap, { once: true });
    window.addEventListener("DOMContentLoaded", () => {
      if (!getApi()) {
        renderTable();
      }
    });
  }
})();
