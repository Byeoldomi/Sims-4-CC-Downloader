/**
 * Sims 4 CC Downloader 프론트엔드 애플리케이션 스크립트.
 * pywebview 브릿지(window.pywebview.api)와 통신하여 Mods 및 하위 폴더 설정,
 * 배포글 메타데이터 자동 추출, CC 등록·수정·삭제, 제작자·무드렛·유형 필터링,
 * 일괄 다운로드, 4가지 파일 충돌 해결, 도메인 보안 규칙 및 업적 현황을 처리합니다.
 */

(function () {
  "use strict";

  const CATEGORY_LABELS = {
    hair: "헤어",
    clothes: "의상",
    makeup: "메이크업",
    skin: "스킨",
    preset: "프리셋",
    accessory: "액세서리",
    pose: "포즈",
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
    activeCreator: "all",
    searchQuery: "",
    activeDownloads: new Set(),
    isBatchRunning: false,
    pendingDeleteItemId: null,
    conflictResolver: null,
  };

  const el = {
    modsPathBadge: document.getElementById("modsPathBadge"),
    modsPathText: document.getElementById("modsPathText"),
    selectModsBtn: document.getElementById("selectModsBtn"),
    openDomainsBtn: document.getElementById("openDomainsBtn"),
    openAchievementsBtn: document.getElementById("openAchievementsBtn"),
    achievementProgressChip: document.getElementById("achievementProgressChip"),

    registerForm: document.getElementById("ccRegisterForm"),
    ccNameInput: document.getElementById("ccName"),
    creatorNameInput: document.getElementById("creatorName"),
    ccCategorySelect: document.getElementById("ccCategory"),
    subFolderInput: document.getElementById("subFolder"),
    selectSubFolderBtn: document.getElementById("selectSubFolderBtn"),
    sourceUrlInput: document.getElementById("sourceUrl"),
    extractMetaBtn: document.getElementById("extractMetaBtn"),
    downloadUrlInput: document.getElementById("downloadUrl"),
    registerSubmitBtn: document.getElementById("registerSubmitBtn"),

    statusFilterGroup: document.getElementById("statusFilterGroup"),
    categoryFilterGroup: document.getElementById("categoryFilterGroup"),
    creatorFilterSelect: document.getElementById("creatorFilterSelect"),
    searchQueryInput: document.getElementById("searchQueryInput"),
    resetFiltersBtn: document.getElementById("resetFiltersBtn"),

    ccTableBody: document.getElementById("ccTableBody"),
    emptyState: document.getElementById("emptyState"),
    visibleCountBadge: document.getElementById("visibleCountBadge"),
    batchDownloadBtn: document.getElementById("batchDownloadBtn"),
    batchDownloadBtnLabel: document.getElementById("batchDownloadBtnLabel"),
    refreshListBtn: document.getElementById("refreshListBtn"),
    toastContainer: document.getElementById("toastContainer"),

    // 파일 충돌 모달
    conflictModal: document.getElementById("conflictModal"),
    conflictModalDesc: document.getElementById("conflictModalDesc"),
    conflictRenameBox: document.getElementById("conflictRenameBox"),
    conflictRenameInputs: document.getElementById("conflictRenameInputs"),
    conflictCancelBtn: document.getElementById("conflictCancelBtn"),
    conflictConfirmBtn: document.getElementById("conflictConfirmBtn"),

    // 항목 수정 모달
    editItemModal: document.getElementById("editItemModal"),
    editItemForm: document.getElementById("editItemForm"),
    editItemId: document.getElementById("editItemId"),
    editCcName: document.getElementById("editCcName"),
    editCreatorName: document.getElementById("editCreatorName"),
    editCcCategory: document.getElementById("editCcCategory"),
    editSubFolder: document.getElementById("editSubFolder"),
    editSelectSubFolderBtn: document.getElementById("editSelectSubFolderBtn"),
    editSourceUrl: document.getElementById("editSourceUrl"),
    editExtractMetaBtn: document.getElementById("editExtractMetaBtn"),
    editDownloadUrl: document.getElementById("editDownloadUrl"),
    editModalCloseBtn: document.getElementById("editModalCloseBtn"),
    editCancelBtn: document.getElementById("editCancelBtn"),
    editSaveBtn: document.getElementById("editSaveBtn"),

    // 항목 삭제 모달
    deleteItemModal: document.getElementById("deleteItemModal"),
    deleteItemDesc: document.getElementById("deleteItemDesc"),
    deleteCancelBtn: document.getElementById("deleteCancelBtn"),
    deleteConfirmBtn: document.getElementById("deleteConfirmBtn"),

    // 도메인 규칙 모달
    domainRulesModal: document.getElementById("domainRulesModal"),
    domainModalCloseBtn: document.getElementById("domainModalCloseBtn"),
    domainCloseFooterBtn: document.getElementById("domainCloseFooterBtn"),
    addDomainRuleForm: document.getElementById("addDomainRuleForm"),
    newDomainInput: document.getElementById("newDomainInput"),
    newDomainRuleType: document.getElementById("newDomainRuleType"),
    newDomainNote: document.getElementById("newDomainNote"),
    domainRulesList: document.getElementById("domainRulesList"),
    systemBlockedTags: document.getElementById("systemBlockedTags"),

    // 업적 모달
    achievementsModal: document.getElementById("achievementsModal"),
    achievementsModalCloseBtn: document.getElementById("achievementsModalCloseBtn"),
    achievementsCloseFooterBtn: document.getElementById("achievementsCloseFooterBtn"),
    achievementsSummaryText: document.getElementById("achievementsSummaryText"),
    achievementsList: document.getElementById("achievementsList"),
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
    }, 3800);
  }

  function notifyUnlockedAchievements(unlockedList) {
    if (!Array.isArray(unlockedList) || unlockedList.length === 0) {
      return;
    }
    for (const ach of unlockedList) {
      showToast(`업적 달성: ${ach.title} — ${ach.description}`, "happy");
    }
    refreshAchievementBadgeOnly();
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

  function updateCreatorFilterOptions() {
    const countsByCreator = new Map();
    for (const item of state.allItems) {
      const name = String(item.creator_name || "").trim();
      if (!name) continue;
      countsByCreator.set(name, (countsByCreator.get(name) || 0) + 1);
    }

    const sortedCreators = Array.from(countsByCreator.keys()).sort((a, b) =>
      a.localeCompare(b, "ko")
    );

    if (
      state.activeCreator !== "all" &&
      !countsByCreator.has(state.activeCreator)
    ) {
      state.activeCreator = "all";
    }

    const optionsHtml = [
      '<option value="all">전체 제작자</option>',
      ...sortedCreators.map((creator) => {
        const count = countsByCreator.get(creator) || 0;
        const selected = state.activeCreator === creator ? " selected" : "";
        return `<option value="${escapeHtml(creator)}"${selected}>${escapeHtml(creator)} (${count})</option>`;
      }),
    ].join("");

    el.creatorFilterSelect.innerHTML = optionsHtml;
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
    const q = state.searchQuery.trim().toLowerCase();
    return state.allItems.filter((item) => {
      const statusMatch =
        state.activeStatus === "all" || item.status === state.activeStatus;
      const categoryMatch =
        state.activeCategory === "all" || item.category === state.activeCategory;
      const creatorMatch =
        state.activeCreator === "all" || item.creator_name === state.activeCreator;

      if (!statusMatch || !categoryMatch || !creatorMatch) {
        return false;
      }
      if (!q) {
        return true;
      }

      const haystack = [
        item.name,
        item.creator_name,
        item.sub_folder,
        item.file_name,
        CATEGORY_LABELS[item.category] || item.category,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();

      return haystack.includes(q);
    });
  }

  function buildRowActionsHtml(item) {
    const isRunning =
      item.status === "downloading" || state.activeDownloads.has(item.id);

    let downloadBtnHtml = "";
    if (isRunning) {
      downloadBtnHtml = `
        <button type="button" class="pill-btn pill-btn--focused pill-btn--sm" disabled>
          <svg viewBox="0 0 16 16" class="icon-sm spin-svg" fill="none" aria-hidden="true">
            <circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.8" stroke-dasharray="22 12" stroke-linecap="round"/>
          </svg>
          <span>검증 중</span>
        </button>
      `;
    } else {
      const isDone = item.status === "completed";
      const btnClass = isDone ? "pill-btn--happy" : "pill-btn--inspired";
      const label = isDone ? "다시 받기" : "다운로드";
      downloadBtnHtml = `
        <button type="button" class="pill-btn ${btnClass} pill-btn--sm js-download-btn" data-item-id="${item.id}" ${state.isBatchRunning ? "disabled" : ""}>
          <svg viewBox="0 0 16 16" class="icon-sm" fill="none" aria-hidden="true">
            <path d="M8 2.8v6.8M5.4 7.4 8 10l2.6-2.6M3 12.6h10" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
          <span>${label}</span>
        </button>
      `;
    }

    return `
      <div class="row-action-group">
        ${downloadBtnHtml}
        <button type="button" class="pill-btn pill-btn--ghost pill-btn--sm js-edit-btn" data-item-id="${item.id}" ${isRunning ? "disabled" : ""}>
          <span>수정</span>
        </button>
        <button type="button" class="pill-btn pill-btn--ghost pill-btn--sm js-delete-btn" data-item-id="${item.id}" ${isRunning ? "disabled" : ""}>
          <span>삭제</span>
        </button>
      </div>
    `;
  }

  function renderTable() {
    updateStatusCounts();
    updateCreatorFilterOptions();

    const filtered = getFilteredItems();
    el.visibleCountBadge.textContent = `${filtered.length}개`;
    el.batchDownloadBtn.disabled = state.isBatchRunning || filtered.length === 0;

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
        const categoryLabel =
          CATEGORY_LABELS[item.category] || item.category || "기타";
        const subFolderHtml = item.sub_folder
          ? `<span class="cc-subfolder">하위 폴더: ${escapeHtml(item.sub_folder)}</span>`
          : "";
        const fileNameHtml = item.file_name
          ? `<span class="cc-file-meta">설치 파일: ${escapeHtml(item.file_name)}</span>`
          : "";
        const safeDownloadUrl = escapeHtml(item.download_url);
        const safeSourceUrl = escapeHtml(item.source_url);

        return `
          <tr data-row-id="${item.id}">
            <td>
              <div class="cc-name-cell">
                <span class="cc-title">${escapeHtml(item.name)}</span>
                ${subFolderHtml}
                ${fileNameHtml}
              </div>
            </td>
            <td>
              <span class="creator-chip">${escapeHtml(item.creator_name || "미상")}</span>
            </td>
            <td>
              <div class="link-cell-wrap">
                <span class="link-text" title="${safeDownloadUrl}">${safeDownloadUrl}</span>
                <button type="button" class="mini-link-btn js-open-source-btn" data-source-url="${safeSourceUrl}" title="${safeSourceUrl}">
                  배포글 열기
                </button>
              </div>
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
              ${buildRowActionsHtml(item)}
            </td>
          </tr>
        `;
      })
      .join("");

    el.ccTableBody.innerHTML = rowsHtml;
  }

  // ------------------------------------------------------------------
  // 초기 데이터 및 업적 로드
  // ------------------------------------------------------------------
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

  async function refreshAchievementBadgeOnly() {
    const api = getApi();
    if (!api) return;
    const res = await api.list_achievements();
    if (res && res.ok && res.data) {
      el.achievementProgressChip.textContent = `${res.data.unlocked_count}/${res.data.total_count}`;
    }
  }

  // ------------------------------------------------------------------
  // 폴더 선택 및 배포글 메타데이터 자동 추출
  // ------------------------------------------------------------------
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

  async function handlePickSubFolder(targetInput, triggerBtn) {
    const api = getApi();
    if (!api) {
      showToast("백엔드 브릿지가 아직 준비되지 않았습니다.", "uncomfortable");
      return;
    }

    triggerBtn.disabled = true;
    try {
      const res = await api.select_sub_folder();
      if (res && res.ok && res.data) {
        if (res.data.selected) {
          targetInput.value = res.data.sub_folder || "";
          showToast(res.message || "하위 폴더가 지정되었습니다.", "happy");
        }
      } else {
        showToast((res && res.message) || "하위 폴더를 선택할 수 없습니다.", "uncomfortable");
      }
    } finally {
      triggerBtn.disabled = false;
    }
  }

  async function handleExtractMetadata({
    urlInput,
    nameInput,
    creatorInput,
    categorySelect,
    triggerBtn,
    onlyFillEmpty = false,
  }) {
    const api = getApi();
    if (!api) return;

    const rawUrl = String(urlInput.value || "").trim();
    if (!rawUrl) {
      if (!onlyFillEmpty) {
        showToast("배포글 URL을 먼저 입력해 주세요.", "uncomfortable");
      }
      return;
    }

    if (triggerBtn) triggerBtn.disabled = true;
    try {
      const res = await api.extract_source_metadata(rawUrl);
      if (res && res.ok && res.data) {
        const { name, creator_name, suggested_category } = res.data;
        if (name && (!onlyFillEmpty || !nameInput.value.trim())) {
          nameInput.value = name;
        }
        if (creator_name && (!onlyFillEmpty || !creatorInput.value.trim())) {
          creatorInput.value = creator_name;
        }
        if (
          suggested_category &&
          Object.prototype.hasOwnProperty.call(CATEGORY_LABELS, suggested_category)
        ) {
          categorySelect.value = suggested_category;
        }
        showToast(res.message || "배포글 정보를 자동으로 채웠습니다.", "happy");
      } else if (!onlyFillEmpty) {
        showToast((res && res.message) || "정보를 추출하지 못했습니다.", "uncomfortable");
      }
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  // ------------------------------------------------------------------
  // CC 항목 등록, 수정, 삭제
  // ------------------------------------------------------------------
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
      showToast(
        "필수 항목(CC 이름, 제작자, 배포글 URL, 다운로드 URL)을 입력해 주세요.",
        "uncomfortable"
      );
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
        if (res.data && res.data.unlocked_achievements) {
          notifyUnlockedAchievements(res.data.unlocked_achievements);
        }
        await loadCcItems();
      } else {
        showToast((res && res.message) || "CC 등록에 실패했습니다.", "uncomfortable");
      }
    } finally {
      el.registerSubmitBtn.disabled = false;
    }
  }

  function openEditModal(itemId) {
    const item = state.allItems.find((entry) => entry.id === itemId);
    if (!item) return;

    el.editItemId.value = String(item.id);
    el.editCcName.value = item.name || "";
    el.editCreatorName.value = item.creator_name || "";
    el.editCcCategory.value = Object.prototype.hasOwnProperty.call(
      CATEGORY_LABELS,
      item.category
    )
      ? item.category
      : "etc";
    el.editSubFolder.value = item.sub_folder || "";
    el.editSourceUrl.value = item.source_url || "";
    el.editDownloadUrl.value = item.download_url || "";
    el.editItemModal.hidden = false;
  }

  function closeEditModal() {
    el.editItemModal.hidden = true;
  }

  async function handleEditSubmit(event) {
    event.preventDefault();
    const api = getApi();
    if (!api) return;

    const itemId = Number(el.editItemId.value);
    const name = el.editCcName.value.trim();
    const creatorName = el.editCreatorName.value.trim();
    const category = el.editCcCategory.value.trim() || "etc";
    const subFolder = el.editSubFolder.value.trim();
    const sourceUrl = el.editSourceUrl.value.trim();
    const downloadUrl = el.editDownloadUrl.value.trim();

    el.editSaveBtn.disabled = true;
    try {
      const res = await api.update_cc_item(
        itemId,
        name,
        creatorName,
        sourceUrl,
        downloadUrl,
        category,
        subFolder
      );
      if (res && res.ok) {
        closeEditModal();
        showToast(res.message || "항목이 수정되었습니다.", "happy");
        if (res.data && res.data.unlocked_achievements) {
          notifyUnlockedAchievements(res.data.unlocked_achievements);
        }
        await loadCcItems();
      } else {
        showToast((res && res.message) || "항목 수정에 실패했습니다.", "uncomfortable");
      }
    } finally {
      el.editSaveBtn.disabled = false;
    }
  }

  function openDeleteModal(itemId) {
    const item = state.allItems.find((entry) => entry.id === itemId);
    if (!item) return;

    state.pendingDeleteItemId = itemId;
    const fileInfo = item.file_name
      ? ` (설치 기록 파일: ${item.file_name})`
      : " (아직 Mods 폴더에 설치된 파일 기록이 없습니다)";
    el.deleteItemDesc.textContent = `'${item.name}' 항목을 삭제하려고 합니다.${fileInfo} 삭제 범위를 선택해 주세요.`;

    const defaultRadio = el.deleteItemModal.querySelector(
      'input[name="deleteMode"][value="list_only"]'
    );
    if (defaultRadio) defaultRadio.checked = true;
    el.deleteItemModal.hidden = false;
  }

  function closeDeleteModal() {
    state.pendingDeleteItemId = null;
    el.deleteItemModal.hidden = true;
  }

  async function handleConfirmDelete() {
    const api = getApi();
    if (!api || !state.pendingDeleteItemId) return;

    const selectedRadio = el.deleteItemModal.querySelector(
      'input[name="deleteMode"]:checked'
    );
    const removeModsFiles =
      selectedRadio && selectedRadio.value === "backup_mods";

    el.deleteConfirmBtn.disabled = true;
    try {
      const res = await api.delete_cc_item(
        state.pendingDeleteItemId,
        removeModsFiles
      );
      if (res && res.ok) {
        closeDeleteModal();
        showToast(res.message || "항목이 삭제되었습니다.", "happy");
        await loadCcItems();
      } else {
        showToast((res && res.message) || "삭제에 실패했습니다.", "uncomfortable");
      }
    } finally {
      el.deleteConfirmBtn.disabled = false;
    }
  }

  // ------------------------------------------------------------------
  // 4가지 파일 충돌 선택 모달 및 다운로드 실행
  // ------------------------------------------------------------------
  function updateConflictRenameVisibility() {
    const selected = el.conflictModal.querySelector(
      'input[name="conflictAction"]:checked'
    );
    const action = selected ? selected.value : "backup_overwrite";
    const needsRename =
      action === "rename_keep" || action === "rename_remove_old";
    el.conflictRenameBox.hidden = !needsRename;
  }

  function promptConflictModal(itemName, conflicts) {
    return new Promise((resolve) => {
      state.conflictResolver = resolve;

      const namesText = conflicts.map((c) => c.original_name).join(", ");
      el.conflictModalDesc.textContent = `'${itemName}' 항목의 배치 경로에 같은 이름의 파일(${namesText})이 이미 있습니다. 처리 방식을 선택해 주세요.`;

      const defaultRadio = el.conflictModal.querySelector(
        'input[name="conflictAction"][value="backup_overwrite"]'
      );
      if (defaultRadio) defaultRadio.checked = true;

      el.conflictRenameInputs.innerHTML = conflicts
        .map(
          (conflict, idx) => `
          <label class="rename-row">
            <span>기존 파일: ${escapeHtml(conflict.original_name)}</span>
            <input
              type="text"
              class="js-conflict-rename-input"
              data-original-name="${escapeHtml(conflict.original_name)}"
              data-idx="${idx}"
              value="${escapeHtml(conflict.suggested_name)}"
            />
          </label>
        `
        )
        .join("");

      updateConflictRenameVisibility();
      el.conflictModal.hidden = false;
    });
  }

  function closeConflictModalWithDecision(decision) {
    el.conflictModal.hidden = true;
    const resolver = state.conflictResolver;
    state.conflictResolver = null;
    if (resolver) {
      resolver(decision);
    }
  }

  function syncItemResultPayload(itemId, targetItem, payload) {
    if (!payload) return;
    if (payload.unlocked_achievements) {
      notifyUnlockedAchievements(payload.unlocked_achievements);
    }
    if (payload.item) {
      const idx = state.allItems.findIndex((entry) => entry.id === itemId);
      if (idx !== -1) {
        state.allItems[idx] = payload.item;
      }
    } else if (targetItem && payload.status && payload.status !== "conflict") {
      targetItem.status = payload.status;
    }
  }

  async function handleDownloadItem(itemId, { quietStartToast = false } = {}) {
    const api = getApi();
    if (!api) {
      showToast("백엔드 브릿지가 아직 준비되지 않았습니다.", "uncomfortable");
      return false;
    }

    if (state.activeDownloads.has(itemId)) {
      return false;
    }

    state.activeDownloads.add(itemId);
    const targetItem = state.allItems.find((item) => item.id === itemId);
    const previousStatus = targetItem ? targetItem.status : "pending";
    if (targetItem) {
      targetItem.status = "downloading";
      renderTable();
    }
    if (!quietStartToast) {
      showToast("3중 보안 검증 및 격리 다운로드를 시작합니다.", "focused");
    }

    try {
      const res = await api.download_cc_item(itemId);
      const payload = res && res.data ? res.data : null;

      // 동일 파일명 충돌 감지 시 4가지 선택 모달 호출
      if (payload && payload.status === "conflict" && payload.conflict_token) {
        const decision = await promptConflictModal(
          targetItem ? targetItem.name : `항목 #${itemId}`,
          Array.isArray(payload.conflicts) ? payload.conflicts : []
        );

        if (!decision || decision.cancelled) {
          await api.cancel_download_conflict(payload.conflict_token);
          if (targetItem) {
            targetItem.status = previousStatus;
          }
          showToast("다운로드 배치가 취소되었습니다.", "inspired");
          return false;
        }

        const resolveRes = await api.resolve_download_conflict(
          payload.conflict_token,
          decision.action,
          decision.customNames
        );
        syncItemResultPayload(itemId, targetItem, resolveRes && resolveRes.data);
        if (resolveRes && resolveRes.ok) {
          showToast(
            resolveRes.message || "파일 충돌 처리 및 배치가 완료되었습니다.",
            "happy"
          );
          return true;
        }
        showToast(
          (resolveRes && resolveRes.message) || "파일 충돌 처리에 실패했습니다.",
          "uncomfortable"
        );
        return false;
      }

      syncItemResultPayload(itemId, targetItem, payload);

      if (res && res.ok) {
        showToast(res.message || "다운로드 및 보안 검증이 완료되었습니다.", "happy");
        return true;
      }
      showToast(
        (res && res.message) || "보안 검증 차단 또는 다운로드 실패가 발생했습니다.",
        "uncomfortable"
      );
      return false;
    } catch (error) {
      if (targetItem) {
        targetItem.status = "failed";
      }
      showToast(`다운로드 요청 중 오류가 발생했습니다: ${error}`, "uncomfortable");
      return false;
    } finally {
      state.activeDownloads.delete(itemId);
      renderTable();
    }
  }

  async function handleBatchDownload() {
    if (state.isBatchRunning) return;

    const targets = getFilteredItems();
    if (targets.length === 0) {
      showToast("일괄 다운로드할 항목이 없습니다.", "uncomfortable");
      return;
    }

    state.isBatchRunning = true;
    renderTable();
    let successCount = 0;

    try {
      for (let i = 0; i < targets.length; i += 1) {
        const current = targets[i];
        el.batchDownloadBtnLabel.textContent = `일괄 다운로드 중 (${i + 1}/${targets.length})`;
        const ok = await handleDownloadItem(current.id, { quietStartToast: true });
        if (ok) {
          successCount += 1;
        }
      }
      showToast(
        `일괄 다운로드 완료: 전체 ${targets.length}개 중 ${successCount}개 성공`,
        successCount > 0 ? "happy" : "uncomfortable"
      );
    } finally {
      state.isBatchRunning = false;
      el.batchDownloadBtnLabel.textContent = "표시 목록 일괄 다운로드";
      renderTable();
    }
  }

  // ------------------------------------------------------------------
  // 도메인 규칙 관리 및 업적 현황 모달
  // ------------------------------------------------------------------
  async function loadAndRenderDomainRules() {
    const api = getApi();
    if (!api) return;

    const res = await api.list_domain_rules();
    if (!res || !res.ok || !res.data) {
      showToast((res && res.message) || "도메인 목록을 불러오지 못했습니다.", "uncomfortable");
      return;
    }

    const rules = Array.isArray(res.data.rules) ? res.data.rules : [];
    const systemBlocked = Array.isArray(res.data.system_blocked)
      ? res.data.system_blocked
      : [];

    el.domainRulesList.innerHTML = rules
      .map((rule) => {
        const isAllow = rule.rule_type === "allow";
        const badgeClass = isAllow
          ? "rule-type-badge--allow"
          : "rule-type-badge--block";
        const badgeText = isAllow ? "허용" : "차단";
        const noteText = rule.note ? `— ${escapeHtml(rule.note)}` : "";

        return `
          <div class="domain-rule-item">
            <div class="domain-rule-main">
              <span class="rule-type-badge ${badgeClass}">${badgeText}</span>
              <span class="domain-name">${escapeHtml(rule.domain)}</span>
              <span class="domain-note">${noteText}</span>
            </div>
            <button type="button" class="mini-link-btn js-delete-domain-btn" data-rule-id="${rule.id}">
              삭제
            </button>
          </div>
        `;
      })
      .join("");

    el.systemBlockedTags.innerHTML = systemBlocked
      .map((d) => `<span class="blocked-tag">${escapeHtml(d)}</span>`)
      .join("");
  }

  async function openDomainModal() {
    await loadAndRenderDomainRules();
    el.domainRulesModal.hidden = false;
  }

  function closeDomainModal() {
    el.domainRulesModal.hidden = true;
  }

  async function handleAddDomainRule(event) {
    event.preventDefault();
    const api = getApi();
    if (!api) return;

    const domainInput = el.newDomainInput.value.trim();
    const ruleType = el.newDomainRuleType.value;
    const note = el.newDomainNote.value.trim();

    if (!domainInput) {
      showToast("추가할 도메인을 입력해 주세요.", "uncomfortable");
      return;
    }

    const res = await api.add_domain_rule(domainInput, ruleType, note);
    if (res && res.ok) {
      el.addDomainRuleForm.reset();
      showToast(res.message || "도메인 규칙이 추가되었습니다.", "happy");
      await loadAndRenderDomainRules();
    } else {
      showToast((res && res.message) || "도메인 추가가 거부되었습니다.", "uncomfortable");
    }
  }

  async function openAchievementsModal() {
    const api = getApi();
    if (!api) return;

    const res = await api.list_achievements();
    if (!res || !res.ok || !res.data) {
      showToast((res && res.message) || "업적 정보를 불러오지 못했습니다.", "uncomfortable");
      return;
    }

    const { achievements, unlocked_count, total_count } = res.data;
    el.achievementProgressChip.textContent = `${unlocked_count}/${total_count}`;
    el.achievementsSummaryText.textContent = `전체 ${total_count}개 업적 중 ${unlocked_count}개를 달성했습니다.`;

    el.achievementsList.innerHTML = (achievements || [])
      .map((ach) => {
        const unlocked = Boolean(ach.unlocked_at);
        const cardClass = unlocked ? "achievement-card--unlocked" : "";
        const statusText = unlocked ? "달성 완료" : "미달성";
        return `
          <div class="achievement-card ${cardClass}">
            <div class="achievement-info">
              <strong>${escapeHtml(ach.title)}</strong>
              <span>${escapeHtml(ach.description)}</span>
            </div>
            <span class="achievement-status">${statusText}</span>
          </div>
        `;
      })
      .join("");

    el.achievementsModal.hidden = false;
  }

  function closeAchievementsModal() {
    el.achievementsModal.hidden = true;
  }

  // ------------------------------------------------------------------
  // 이벤트 바인딩
  // ------------------------------------------------------------------
  function bindEvents() {
    el.selectModsBtn.addEventListener("click", handleSelectModsFolder);
    el.openDomainsBtn.addEventListener("click", openDomainModal);
    el.openAchievementsBtn.addEventListener("click", openAchievementsModal);

    // 등록 폼 하위 폴더 선택 및 메타데이터 추출
    el.selectSubFolderBtn.addEventListener("click", () => {
      handlePickSubFolder(el.subFolderInput, el.selectSubFolderBtn);
    });
    el.extractMetaBtn.addEventListener("click", () => {
      handleExtractMetadata({
        urlInput: el.sourceUrlInput,
        nameInput: el.ccNameInput,
        creatorInput: el.creatorNameInput,
        categorySelect: el.ccCategorySelect,
        triggerBtn: el.extractMetaBtn,
        onlyFillEmpty: false,
      });
    });
    el.sourceUrlInput.addEventListener("paste", () => {
      window.setTimeout(() => {
        const pasted = el.sourceUrlInput.value.trim();
        if (
          pasted.startsWith("https://") &&
          !el.ccNameInput.value.trim() &&
          !el.creatorNameInput.value.trim()
        ) {
          handleExtractMetadata({
            urlInput: el.sourceUrlInput,
            nameInput: el.ccNameInput,
            creatorInput: el.creatorNameInput,
            categorySelect: el.ccCategorySelect,
            triggerBtn: el.extractMetaBtn,
            onlyFillEmpty: true,
          });
        }
      }, 80);
    });

    el.registerForm.addEventListener("submit", handleRegisterSubmit);
    el.batchDownloadBtn.addEventListener("click", handleBatchDownload);
    el.refreshListBtn.addEventListener("click", () => {
      loadCcItems();
    });

    // 필터 이벤트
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

    el.creatorFilterSelect.addEventListener("change", () => {
      state.activeCreator = el.creatorFilterSelect.value || "all";
      renderTable();
    });

    el.searchQueryInput.addEventListener("input", () => {
      state.searchQuery = el.searchQueryInput.value || "";
      renderTable();
    });

    el.resetFiltersBtn.addEventListener("click", () => {
      state.activeStatus = "all";
      state.activeCategory = "all";
      state.activeCreator = "all";
      state.searchQuery = "";
      el.searchQueryInput.value = "";
      el.creatorFilterSelect.value = "all";

      el.statusFilterGroup
        .querySelectorAll(".filter-pill")
        .forEach((p) => p.classList.toggle("is-active", p.getAttribute("data-status") === "all"));
      el.categoryFilterGroup
        .querySelectorAll(".filter-pill")
        .forEach((p) => p.classList.toggle("is-active", p.getAttribute("data-category") === "all"));

      renderTable();
    });

    // 테이블 행 버튼 이벤트 위임
    el.ccTableBody.addEventListener("click", async (event) => {
      const downloadBtn = event.target.closest(".js-download-btn");
      if (downloadBtn) {
        const itemId = Number(downloadBtn.getAttribute("data-item-id"));
        if (Number.isInteger(itemId) && itemId > 0) {
          handleDownloadItem(itemId);
        }
        return;
      }

      const editBtn = event.target.closest(".js-edit-btn");
      if (editBtn) {
        const itemId = Number(editBtn.getAttribute("data-item-id"));
        if (Number.isInteger(itemId) && itemId > 0) {
          openEditModal(itemId);
        }
        return;
      }

      const deleteBtn = event.target.closest(".js-delete-btn");
      if (deleteBtn) {
        const itemId = Number(deleteBtn.getAttribute("data-item-id"));
        if (Number.isInteger(itemId) && itemId > 0) {
          openDeleteModal(itemId);
        }
        return;
      }

      const openSourceBtn = event.target.closest(".js-open-source-btn");
      if (openSourceBtn) {
        const api = getApi();
        const url = openSourceBtn.getAttribute("data-source-url") || "";
        if (api && url) {
          const res = await api.open_source_url(url);
          if (res && !res.ok) {
            showToast(res.message || "배포글을 열지 못했습니다.", "uncomfortable");
          }
        }
      }
    });

    // 파일 충돌 모달 이벤트
    el.conflictModal.addEventListener("change", (event) => {
      if (event.target && event.target.name === "conflictAction") {
        updateConflictRenameVisibility();
      }
    });
    el.conflictCancelBtn.addEventListener("click", () => {
      closeConflictModalWithDecision({ cancelled: true });
    });
    el.conflictConfirmBtn.addEventListener("click", () => {
      const selected = el.conflictModal.querySelector(
        'input[name="conflictAction"]:checked'
      );
      const action = selected ? selected.value : "backup_overwrite";
      const customNames = {};
      el.conflictRenameInputs
        .querySelectorAll(".js-conflict-rename-input")
        .forEach((input) => {
          const orig = input.getAttribute("data-original-name");
          if (orig) {
            customNames[orig] = input.value.trim();
          }
        });
      closeConflictModalWithDecision({
        cancelled: false,
        action,
        customNames,
      });
    });

    // 항목 수정 모달 이벤트
    el.editModalCloseBtn.addEventListener("click", closeEditModal);
    el.editCancelBtn.addEventListener("click", closeEditModal);
    el.editSelectSubFolderBtn.addEventListener("click", () => {
      handlePickSubFolder(el.editSubFolder, el.editSelectSubFolderBtn);
    });
    el.editExtractMetaBtn.addEventListener("click", () => {
      handleExtractMetadata({
        urlInput: el.editSourceUrl,
        nameInput: el.editCcName,
        creatorInput: el.editCreatorName,
        categorySelect: el.editCcCategory,
        triggerBtn: el.editExtractMetaBtn,
        onlyFillEmpty: false,
      });
    });
    el.editItemForm.addEventListener("submit", handleEditSubmit);

    // 항목 삭제 모달 이벤트
    el.deleteCancelBtn.addEventListener("click", closeDeleteModal);
    el.deleteConfirmBtn.addEventListener("click", handleConfirmDelete);

    // 도메인 모달 이벤트
    el.domainModalCloseBtn.addEventListener("click", closeDomainModal);
    el.domainCloseFooterBtn.addEventListener("click", closeDomainModal);
    el.addDomainRuleForm.addEventListener("submit", handleAddDomainRule);
    el.domainRulesList.addEventListener("click", async (event) => {
      const delBtn = event.target.closest(".js-delete-domain-btn");
      if (!delBtn) return;
      const api = getApi();
      const ruleId = Number(delBtn.getAttribute("data-rule-id"));
      if (api && Number.isInteger(ruleId) && ruleId > 0) {
        const res = await api.delete_domain_rule(ruleId);
        if (res && res.ok) {
          showToast(res.message || "도메인 규칙이 삭제되었습니다.", "happy");
          await loadAndRenderDomainRules();
        } else {
          showToast((res && res.message) || "규칙 삭제에 실패했습니다.", "uncomfortable");
        }
      }
    });

    // 업적 모달 이벤트
    el.achievementsModalCloseBtn.addEventListener("click", closeAchievementsModal);
    el.achievementsCloseFooterBtn.addEventListener("click", closeAchievementsModal);
  }

  async function bootstrap() {
    bindEvents();
    await loadSettings();
    await loadCcItems();
    await refreshAchievementBadgeOnly();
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
