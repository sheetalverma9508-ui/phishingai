(() => {
  "use strict";

  const state = {
    history: [],
    activeFilter: "All",
    searchQuery: "",
    scanning: false,
    scannerMode: "url",
    selectedQrFile: null,
    latestScan: null,
    chatHistory: [],
    chatBusy: false,
    cameraStream: null,
    cameraLoopTimer: null,
  };

  // Scanner Elements
  const tabUrlBtn = document.getElementById("tabUrlBtn");
  const tabQrBtn = document.getElementById("tabQrBtn");
  const urlScannerPanel = document.getElementById("urlScannerPanel");
  const qrScannerPanel = document.getElementById("qrScannerPanel");

  const scanForm = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const clearInputBtn = document.getElementById("clearInputBtn");
  const scanBtn = document.getElementById("scanBtn");
  const btnLabel = scanBtn.querySelector(".btn-label");
  const btnSpinner = scanBtn.querySelector(".btn-spinner");

  const qrForm = document.getElementById("qrForm");
  const qrDropzone = document.getElementById("qrDropzone");
  const qrFileInput = document.getElementById("qrFileInput");
  const qrPlaceholder = document.getElementById("qrPlaceholder");
  const qrPreviewWrap = document.getElementById("qrPreviewWrap");
  const qrPreviewImg = document.getElementById("qrPreviewImg");
  const qrFileName = document.getElementById("qrFileName");
  const scanQrBtn = document.getElementById("scanQrBtn");
  const qrBtnLabel = scanQrBtn.querySelector(".btn-label");
  const qrBtnSpinner = scanQrBtn.querySelector(".btn-spinner");
  const clearQrBtn = document.getElementById("clearQrBtn");

  // Live Camera QR Elements
  const toggleCameraBtn = document.getElementById("toggleCameraBtn");
  const qrCameraBox = document.getElementById("qrCameraBox");
  const qrVideo = document.getElementById("qrVideo");
  const qrCanvas = document.getElementById("qrCanvas");
  const qrCameraStatus = document.getElementById("qrCameraStatus");
  const captureCameraBtn = document.getElementById("captureCameraBtn");
  const stopCameraBtn = document.getElementById("stopCameraBtn");

  const scanLoadingBanner = document.getElementById("scanLoadingBanner");
  const scanLoadingText = document.getElementById("scanLoadingText");
  const scanError = document.getElementById("scanError");

  // Result Elements
  const resultPanel = document.getElementById("resultPanel");
  const resultRiskBadge = document.getElementById("resultRiskBadge");
  const resultSourceBadge = document.getElementById("resultSourceBadge");
  const resultClassification = document.getElementById("resultClassification");
  const resultStatus = document.getElementById("resultStatus");
  const resultUrl = document.getElementById("resultUrl");
  const urlAnatomyBar = document.getElementById("urlAnatomyBar");
  const resultRiskScore = document.getElementById("resultRiskScore");
  const gaugeProgress = document.getElementById("gaugeProgress");
  const geminiModelTag = document.getElementById("geminiModelTag");
  const geminiContent = document.getElementById("geminiContent");
  const downloadReportBtn = document.getElementById("downloadReportBtn");
  const askAssistantBtn = document.getElementById("askAssistantBtn");
  const reasonsList = document.getElementById("reasonsList");
  const recommendationBox = document.getElementById("recommendationBox");
  const resultRecommendation = document.getElementById("resultRecommendation");
  const featureTelemetryGrid = document.getElementById("featureTelemetryGrid");
  const modelConfidenceNote = document.getElementById("modelConfidenceNote");
  const resultDisclaimer = document.getElementById("resultDisclaimer");

  // Dashboard Elements
  const statTotalScans = document.getElementById("statTotalScans");
  const statQrSub = document.getElementById("statQrSub");
  const statLegitCount = document.getElementById("statLegitCount");
  const statLegitPct = document.getElementById("statLegitPct");
  const statPhishCount = document.getElementById("statPhishCount");
  const statPhishPct = document.getElementById("statPhishPct");
  const statSuspCount = document.getElementById("statSuspCount");
  const statSuspPct = document.getElementById("statSuspPct");
  const avgRiskBadge = document.getElementById("avgRiskBadge");
  const donutChartContainer = document.getElementById("donutChartContainer");
  const trendChartContainer = document.getElementById("trendChartContainer");

  // Assistant Elements
  const chatMessages = document.getElementById("chatMessages");
  const chatForm = document.getElementById("chatForm");
  const chatInput = document.getElementById("chatInput");
  const chatSendBtn = document.getElementById("chatSendBtn");
  const chatBtnLabel = chatSendBtn.querySelector(".btn-label");
  const chatBtnSpinner = chatSendBtn.querySelector(".btn-spinner");
  const chatError = document.getElementById("chatError");
  const chatContextPill = document.getElementById("chatContextPill");
  const clearChatBtn = document.getElementById("clearChatBtn");
  const prefillMsgBtn = document.getElementById("prefillMsgBtn");

  // History, Exports & Modals
  const historyTableBody = document.getElementById("historyTableBody");
  const historySearch = document.getElementById("historySearch");
  const exportCsvBtn = document.getElementById("exportCsvBtn");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const refreshDashboardBtn = document.getElementById("refreshDashboardBtn");
  const confirmModal = document.getElementById("confirmModal");
  const cancelClearBtn = document.getElementById("cancelClearBtn");
  const confirmClearBtn = document.getElementById("confirmClearBtn");
  const inspectModal = document.getElementById("inspectModal");
  const closeInspectBtn = document.getElementById("closeInspectBtn");
  const inspectBody = document.getElementById("inspectBody");
  const toastContainer = document.getElementById("toastContainer");

  function showToast(message) {
    const item = document.createElement("div");
    item.className = "toast-item";
    item.textContent = message;
    toastContainer.appendChild(item);
    setTimeout(() => {
      item.remove();
    }, 3200);
  }

  function colorToHex(color) {
    if (color === "green") return "#10b981";
    if (color === "red") return "#ef4444";
    return "#f59e0b";
  }

  function classificationToColor(classification) {
    if (classification === "Legitimate Website") return "green";
    if (classification === "Phishing Website") return "red";
    return "yellow";
  }

  function inferRiskLevel(scan) {
    if (scan.risk_level) return scan.risk_level;
    if (scan.classification === "Phishing Website") return "High";
    if (scan.classification === "Suspicious Website") return "Medium";
    return "Low";
  }

  function setScanningState(isScanning, mode = "url") {
    state.scanning = isScanning;
    scanBtn.disabled = isScanning;
    scanQrBtn.disabled = isScanning;

    btnLabel.textContent = isScanning && mode === "url" ? "Analyzing..." : "Scan Website";
    btnSpinner.classList.toggle("hidden", !(isScanning && mode === "url"));

    qrBtnLabel.textContent = isScanning && mode === "qr" ? "Decoding..." : "Scan QR Code";
    qrBtnSpinner.classList.toggle("hidden", !(isScanning && mode === "qr"));

    scanLoadingText.textContent =
      mode === "qr"
        ? "Decoding QR image offline, extracting 31 URL features, running Random Forest + Gemini AI..."
        : "Extracting 31 URL features, running Random Forest inference, and generating Gemini AI brief...";
    scanLoadingBanner.classList.toggle("hidden", !isScanning);
  }

  function showError(message) {
    scanError.textContent = message;
    scanError.classList.remove("hidden");
  }

  function clearError() {
    scanError.textContent = "";
    scanError.classList.add("hidden");
  }

  function stopCamera() {
    if (state.cameraLoopTimer) {
      clearInterval(state.cameraLoopTimer);
      state.cameraLoopTimer = null;
    }
    if (state.cameraStream) {
      state.cameraStream.getTracks().forEach((t) => t.stop());
      state.cameraStream = null;
    }
    qrVideo.srcObject = null;
    qrCameraBox.classList.add("hidden");
    toggleCameraBtn.textContent = "Use Live Camera";
  }

  function switchScannerMode(mode) {
    state.scannerMode = mode;
    clearError();
    const isUrl = mode === "url";
    if (isUrl) stopCamera();
    tabUrlBtn.classList.toggle("active", isUrl);
    tabUrlBtn.setAttribute("aria-selected", String(isUrl));
    tabQrBtn.classList.toggle("active", !isUrl);
    tabQrBtn.setAttribute("aria-selected", String(!isUrl));
    urlScannerPanel.classList.toggle("hidden", !isUrl);
    qrScannerPanel.classList.toggle("hidden", isUrl);
  }

  function renderUrlAnatomy(parts) {
    urlAnatomyBar.innerHTML = "";
    if (!parts) return;

    const chips = [
      {
        label: "Scheme",
        value: parts.scheme === "https" ? "https:// (Encrypted)" : parts.scheme === "http" ? "http:// (Unencrypted)" : "unspecified",
        cls: parts.scheme === "https" ? "" : "anatomy-warn",
      },
    ];

    if (parts.subdomain) {
      chips.push({
        label: "Subdomain",
        value: parts.subdomain,
        cls: parts.brand_impersonation ? "anatomy-danger" : "",
      });
    }

    chips.push({
      label: parts.has_ip ? "IP Host" : "True Domain",
      value: parts.registered_domain || "",
      cls: parts.has_ip ? "anatomy-danger" : "anatomy-domain",
    });

    if (parts.path_and_query && parts.path_and_query !== "/") {
      chips.push({
        label: "Path",
        value: parts.path_and_query.length > 42 ? `${parts.path_and_query.slice(0, 42)}...` : parts.path_and_query,
        cls: "",
      });
    }

    chips.forEach((c) => {
      const div = document.createElement("div");
      div.className = `anatomy-chip ${c.cls}`.trim();
      const lbl = document.createElement("span");
      lbl.className = "anatomy-label";
      lbl.textContent = c.label;
      const val = document.createElement("span");
      val.className = "anatomy-val";
      val.textContent = c.value;
      div.append(lbl, val);
      urlAnatomyBar.appendChild(div);
    });
  }

  function renderTelemetryItems(container, summary) {
    container.innerHTML = "";
    const entries = [
      ["URL Length", `${summary.url_length ?? 0} chars`],
      ["HTTPS", summary.uses_https ? "Yes (HTTPS)" : "No"],
      ["IP Hostname", summary.has_ip_address ? "Yes (Flagged)" : "No"],
      ["Subdomains", String(summary.num_subdomains ?? 0)],
      ["Keywords Found", String(summary.suspicious_keyword_count ?? 0)],
      ["High-Risk TLD", summary.has_suspicious_tld ? "Yes" : "No"],
      ["URL Shortener", summary.is_shortened_url ? "Yes" : "No"],
      ["Host Entropy", String(summary.hostname_entropy ?? 0)],
    ];

    entries.forEach(([key, val]) => {
      const item = document.createElement("div");
      item.className = "telemetry-item";
      const kSpan = document.createElement("span");
      kSpan.className = "telemetry-key";
      kSpan.textContent = key;
      const vSpan = document.createElement("span");
      vSpan.className = "telemetry-val";
      vSpan.textContent = val;
      item.append(kSpan, vSpan);
      container.appendChild(item);
    });
  }

  function renderReasons(container, reasons) {
    container.innerHTML = "";
    (reasons || []).forEach((reason) => {
      const li = document.createElement("li");
      const sev = ["danger", "warning", "safe"].includes(reason.severity)
        ? reason.severity
        : "warning";
      li.className = `reason-item reason-${sev}`;

      const title = document.createElement("div");
      title.className = "reason-title";
      title.textContent = reason.title || "Security Observation";

      const detail = document.createElement("div");
      detail.className = "reason-detail";
      detail.textContent = reason.detail || "";

      li.append(title, detail);
      container.appendChild(li);
    });
  }

  function renderGeminiAnalysis(container, gemini) {
    container.innerHTML = "";
    if (!gemini || gemini.status !== "ok") {
      const notice = document.createElement("div");
      notice.className = "gemini-notice";
      notice.textContent =
        (gemini && gemini.message) ||
        "Google Gemini AI explanation is unavailable for this scan. Review the ML prediction and URL indicators below.";
      container.appendChild(notice);
      return;
    }

    if (gemini.plain_english_summary) {
      const summaryP = document.createElement("p");
      summaryP.className = "gemini-summary";
      summaryP.textContent = gemini.plain_english_summary;
      container.appendChild(summaryP);
    }

    const indicators = Array.isArray(gemini.indicator_breakdown) ? gemini.indicator_breakdown : [];
    const recs = Array.isArray(gemini.cybersecurity_recommendations)
      ? gemini.cybersecurity_recommendations
      : [];

    if (indicators.length || recs.length) {
      const cols = document.createElement("div");
      cols.className = "gemini-cols";

      if (indicators.length) {
        const box = document.createElement("div");
        box.className = "gemini-subbox";
        const h4 = document.createElement("h4");
        h4.textContent = "Indicator Breakdown";
        const ul = document.createElement("ul");
        indicators.forEach((txt) => {
          const li = document.createElement("li");
          li.textContent = txt;
          ul.appendChild(li);
        });
        box.append(h4, ul);
        cols.appendChild(box);
      }

      if (recs.length) {
        const box = document.createElement("div");
        box.className = "gemini-subbox";
        const h4 = document.createElement("h4");
        h4.textContent = "Gemini Safety Actions";
        const ul = document.createElement("ul");
        recs.forEach((txt) => {
          const li = document.createElement("li");
          li.textContent = txt;
          ul.appendChild(li);
        });
        box.append(h4, ul);
        cols.appendChild(box);
      }

      container.appendChild(cols);
    }

    if (gemini.personalized_safety_tip) {
      const tip = document.createElement("div");
      tip.className = "gemini-tip";
      const strong = document.createElement("strong");
      strong.textContent = "Personalized Safety Tip: ";
      tip.append(strong, document.createTextNode(gemini.personalized_safety_tip));
      container.appendChild(tip);
    }
  }

  function updateChatContextPill(scan) {
    if (!scan || !scan.url) {
      chatContextPill.classList.add("hidden");
      return;
    }
    chatContextPill.textContent = `Context: ${scan.url}`;
    chatContextPill.title = `Latest scan attached (${scan.risk_level || ""} Risk - ${scan.url})`;
    chatContextPill.classList.remove("hidden");
  }

  function renderScanResult(scan) {
    state.latestScan = scan;
    updateChatContextPill(scan);

    const color = scan.badge_color || classificationToColor(scan.classification);
    const riskLevel = inferRiskLevel(scan);
    resultPanel.classList.remove("hidden", "theme-green", "theme-yellow", "theme-red");
    resultPanel.classList.add(`theme-${color}`);

    resultRiskBadge.className = `status-badge badge-${color}`;
    resultRiskBadge.textContent = `${riskLevel} Risk`;

    resultSourceBadge.textContent =
      scan.source_type === "qr" ? "Source: QR Code Image" : "Source: URL Input";

    resultClassification.textContent = scan.classification;
    resultClassification.style.color = colorToHex(color);
    resultStatus.textContent = scan.status;
    resultUrl.textContent = scan.url;
    renderUrlAnatomy(scan.url_parts);

    const score = Math.max(0, Math.min(100, Number(scan.risk_score) || 0));
    resultRiskScore.textContent = `${score.toFixed(1)}%`;
    resultRiskScore.style.color = colorToHex(color);

    const circumference = 2 * Math.PI * 56;
    const offset = circumference - (score / 100) * circumference;
    gaugeProgress.style.stroke = colorToHex(color);
    gaugeProgress.style.strokeDashoffset = String(offset);

    if (scan.gemini_analysis && scan.gemini_analysis.model) {
      geminiModelTag.textContent = `Model: ${scan.gemini_analysis.model} • Grounded in Random Forest ML output`;
    }
    renderGeminiAnalysis(geminiContent, scan.gemini_analysis);
    renderReasons(reasonsList, scan.reasons);

    recommendationBox.className = `recommendation-box theme-${color}`;
    resultRecommendation.textContent = scan.recommendation;

    renderTelemetryItems(featureTelemetryGrid, scan.feature_summary || {});
    modelConfidenceNote.textContent = scan.model_confidence_note || "";
    resultDisclaimer.textContent = scan.disclaimer || "";
  }

  async function submitScan(rawUrl, sourceMode = "url") {
    clearError();
    const trimmed = (rawUrl || "").trim();
    if (!trimmed) {
      showError("Please enter a website URL before clicking Scan Website.");
      urlInput.focus();
      return;
    }

    setScanningState(true, sourceMode);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed }),
      });
      const contentType = res.headers.get("content-type") || "";
      const data = contentType.includes("application/json") ? await res.json() : {};
      if (!res.ok) {
        showError(data.error || "Unable to analyze this URL.");
        return;
      }

      renderScanResult(data.scan);
      if (data.dashboard) updateDashboardUI(data.dashboard);
      await loadHistory();
      showToast(`Scan complete: ${data.scan.risk_level} Risk (${data.scan.risk_score}%)`);
    } catch (err) {
      showError("Network error while communicating with the PhishGuard AI backend.");
    } finally {
      setScanningState(false, sourceMode);
    }
  }

  function handleQrFileSelection(file) {
    clearError();
    if (!file) {
      state.selectedQrFile = null;
      qrPlaceholder.classList.remove("hidden");
      qrPreviewWrap.classList.add("hidden");
      clearQrBtn.classList.add("hidden");
      return;
    }

    state.selectedQrFile = file;
    qrFileName.textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    qrPlaceholder.classList.add("hidden");
    qrPreviewWrap.classList.remove("hidden");
    clearQrBtn.classList.remove("hidden");

    const reader = new FileReader();
    reader.onload = (ev) => {
      qrPreviewImg.src = ev.target?.result || "";
    };
    reader.readAsDataURL(file);
  }

  async function submitQrFile(file) {
    clearError();
    if (!file) {
      showError("Please upload a QR code image before clicking Scan QR Code.");
      return;
    }

    const formData = new FormData();
    formData.append("file", file);

    setScanningState(true, "qr");
    try {
      const res = await fetch("/api/scan-qr", {
        method: "POST",
        body: formData,
      });
      const contentType = res.headers.get("content-type") || "";
      const data = contentType.includes("application/json") ? await res.json() : {};
      if (!res.ok) {
        const preview = data.decoded_preview ? ` Decoded text: "${data.decoded_preview}"` : "";
        showError((data.error || "Unable to scan QR code image.") + preview);
        return;
      }

      renderScanResult(data.scan);
      if (data.dashboard) updateDashboardUI(data.dashboard);
      await loadHistory();
      showToast(`QR decoded & scanned: ${data.scan.risk_level} Risk`);
    } catch (err) {
      showError("Network error while uploading the QR code image.");
    } finally {
      setScanningState(false, "qr");
    }
  }

  async function startCamera() {
    clearError();
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showError("Live webcam access is not supported in this browser context. Please upload a QR image instead.");
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      state.cameraStream = stream;
      qrVideo.srcObject = stream;
      qrCameraBox.classList.remove("hidden");
      toggleCameraBtn.textContent = "Camera Active";

      if ("BarcodeDetector" in window) {
        qrCameraStatus.textContent = "Auto-detecting QR codes from camera feed...";
        const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        state.cameraLoopTimer = setInterval(async () => {
          if (!state.cameraStream || state.scanning || qrVideo.readyState < 2) return;
          try {
            const codes = await detector.detect(qrVideo);
            if (codes && codes.length && codes[0].rawValue) {
              const foundUrl = codes[0].rawValue;
              stopCamera();
              await submitScan(foundUrl, "qr");
            }
          } catch (_) {
            // Ignore transient frame detection errors
          }
        }, 700);
      } else {
        qrCameraStatus.textContent = "Align QR code in frame, then click Capture & Scan Frame.";
      }
    } catch (err) {
      showError("Camera permission denied or no webcam found. You can upload a QR image above instead.");
    }
  }

  function captureCameraFrame() {
    if (!state.cameraStream || qrVideo.readyState < 2) {
      showError("Camera video is not ready yet.");
      return;
    }
    qrCanvas.width = qrVideo.videoWidth || 640;
    qrCanvas.height = qrVideo.videoHeight || 480;
    const ctx = qrCanvas.getContext("2d");
    ctx.drawImage(qrVideo, 0, 0, qrCanvas.width, qrCanvas.height);
    qrCanvas.toBlob(async (blob) => {
      if (!blob) {
        showError("Could not capture camera frame.");
        return;
      }
      const file = new File([blob], "camera_qr_capture.png", { type: "image/png" });
      stopCamera();
      await submitQrFile(file);
    }, "image/png");
  }

  function appendFormattedText(parent, text) {
    // Safely render inline **bold** and `code` spans using DOM Text nodes
    const tokenPattern = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    let lastIdx = 0;
    let match;
    while ((match = tokenPattern.exec(text)) !== null) {
      if (match.index > lastIdx) {
        parent.appendChild(document.createTextNode(text.slice(lastIdx, match.index)));
      }
      const token = match[0];
      if (token.startsWith("**")) {
        const strong = document.createElement("strong");
        strong.textContent = token.slice(2, -2);
        parent.appendChild(strong);
      } else {
        const code = document.createElement("code");
        code.textContent = token.slice(1, -1);
        parent.appendChild(code);
      }
      lastIdx = tokenPattern.lastIndex;
    }
    if (lastIdx < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIdx)));
    }
  }

  function appendChatBubble(role, text, isError = false) {
    const msg = document.createElement("div");
    msg.className = `chat-msg ${role === "user" ? "chat-user" : "chat-assistant"}`;

    const avatar = document.createElement("div");
    avatar.className = "chat-avatar";
    avatar.textContent = role === "user" ? "You" : "AI";

    const bubble = document.createElement("div");
    bubble.className = "chat-bubble";
    if (isError) {
      bubble.style.borderColor = "rgba(245, 158, 11, 0.5)";
      bubble.style.color = "#fde68a";
    }

    const lines = String(text || "").split(/\r?\n/);
    let currentList = null;

    lines.forEach((rawLine) => {
      const line = rawLine.trim();
      if (!line) {
        currentList = null;
        return;
      }
      if (/^[-*•]\s+/.test(line)) {
        if (!currentList) {
          currentList = document.createElement("ul");
          bubble.appendChild(currentList);
        }
        const li = document.createElement("li");
        appendFormattedText(li, line.replace(/^[-*•]\s+/, ""));
        currentList.appendChild(li);
      } else {
        currentList = null;
        const p = document.createElement("p");
        appendFormattedText(p, line);
        bubble.appendChild(p);
      }
    });

    msg.append(avatar, bubble);
    chatMessages.appendChild(msg);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }

  function setChatBusy(busy) {
    state.chatBusy = busy;
    chatSendBtn.disabled = busy;
    chatBtnLabel.textContent = busy ? "Thinking..." : "Ask Gemini";
    chatBtnSpinner.classList.toggle("hidden", !busy);
  }

  async function sendChatMessage(rawMessage) {
    chatError.classList.add("hidden");
    const msg = (rawMessage || "").trim();
    if (!msg || state.chatBusy) return;

    appendChatBubble("user", msg);
    chatInput.value = "";
    setChatBusy(true);

    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: msg,
          history: state.chatHistory,
          latest_scan: state.latestScan,
        }),
      });
      const contentType = res.headers.get("content-type") || "";
      const data = contentType.includes("application/json") ? await res.json() : {};

      if (!res.ok) {
        chatError.textContent = data.error || "Unable to contact AI Cybersecurity Assistant.";
        chatError.classList.remove("hidden");
        return;
      }

      if (data.status !== "ok") {
        appendChatBubble("assistant", data.message || "Gemini API is currently unavailable.", true);
        return;
      }

      appendChatBubble("assistant", data.reply);
      state.chatHistory.push({ role: "user", content: msg });
      state.chatHistory.push({ role: "assistant", content: data.reply });
      if (state.chatHistory.length > 12) {
        state.chatHistory = state.chatHistory.slice(-12);
      }
    } catch (err) {
      chatError.textContent = "Network error while contacting the AI Cybersecurity Assistant.";
      chatError.classList.remove("hidden");
    } finally {
      setChatBusy(false);
    }
  }

  function downloadLatestReport() {
    if (!state.latestScan) {
      showToast("Run a URL or QR scan first to download a report.");
      return;
    }
    const s = state.latestScan;
    const lines = [
      "============================================================",
      "PhishGuard AI - Security Assessment Report",
      "Tagline: Detect Threats. Protect Your Digital World.",
      "============================================================",
      `Inspected URL   : ${s.url}`,
      `Source          : ${s.source_type === "qr" ? "QR Code Image" : "URL Input"}`,
      `Scanned At      : ${s.scanned_at}`,
      `Risk Level      : ${inferRiskLevel(s)} Risk`,
      `ML Prediction   : ${s.classification}`,
      `Est. Risk Score : ${Number(s.risk_score).toFixed(1)}%`,
      `HTTPS Present   : ${s.uses_https ? "Yes" : "No"}`,
      "",
      "Detected URL Characteristics:",
      ...(s.reasons || []).map((r) => `  - [${r.severity.toUpperCase()}] ${r.title}: ${r.detail}`),
      "",
      `Recommended Action: ${s.recommendation}`,
    ];

    if (s.gemini_analysis && s.gemini_analysis.status === "ok") {
      lines.push(
        "",
        `Google Gemini AI Brief (${s.gemini_analysis.model}):`,
        s.gemini_analysis.plain_english_summary || "",
        "",
        "Gemini Safety Actions:",
        ...(s.gemini_analysis.cybersecurity_recommendations || []).map((rec) => `  - ${rec}`),
        "",
        `Personalized Safety Tip: ${s.gemini_analysis.personalized_safety_tip || ""}`
      );
    }

    lines.push("", `Disclaimer: ${s.disclaimer || ""}`);

    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishguard_report_${s.id || "latest"}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("Downloaded security report (.txt)");
  }

  function exportHistoryCsv() {
    if (!state.history.length) {
      showToast("No scan history available to export.");
      return;
    }
    const escapeCsv = (val) => `"${String(val ?? "").replace(/"/g, '""')}"`;
    const headers = ["ID", "URL", "Source", "Classification", "Risk Level", "Risk Score (%)", "HTTPS", "Scanned At"];
    const rows = state.history.map((r) => [
      r.id,
      r.url,
      r.source_type === "qr" ? "QR" : "URL",
      r.classification,
      inferRiskLevel(r),
      Number(r.risk_score).toFixed(1),
      r.uses_https ? "Yes" : "No",
      r.scanned_at,
    ]);
    const csv = [headers, ...rows].map((row) => row.map(escapeCsv).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "phishguard_scan_history.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Exported ${state.history.length} scan record(s) to CSV`);
  }

  function renderDonutChart(stats) {
    donutChartContainer.innerHTML = "";
    const total = stats.total_scans || 0;
    if (total === 0) {
      const empty = document.createElement("p");
      empty.style.color = "var(--text-muted)";
      empty.textContent = "Scan URLs or QR codes to visualize risk statistics.";
      donutChartContainer.appendChild(empty);
      return;
    }

    const segments = [
      { label: "Low Risk", count: stats.legitimate_count || 0, color: "#10b981" },
      { label: "Medium Risk", count: stats.suspicious_count || 0, color: "#f59e0b" },
      { label: "High Risk", count: stats.phishing_count || 0, color: "#ef4444" },
    ];

    const wrap = document.createElement("div");
    wrap.className = "donut-wrap";

    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 180 180");
    svg.setAttribute("width", "175");
    svg.setAttribute("height", "175");

    const radius = 64;
    const circumference = 2 * Math.PI * radius;
    let cumulativePct = 0;

    segments.forEach((seg) => {
      if (seg.count <= 0) return;
      const pct = seg.count / total;
      const circle = document.createElementNS(ns, "circle");
      circle.setAttribute("cx", "90");
      circle.setAttribute("cy", "90");
      circle.setAttribute("r", String(radius));
      circle.setAttribute("fill", "none");
      circle.setAttribute("stroke", seg.color);
      circle.setAttribute("stroke-width", "22");
      circle.setAttribute(
        "stroke-dasharray",
        `${(pct * circumference).toFixed(2)} ${circumference.toFixed(2)}`
      );
      circle.setAttribute(
        "stroke-dashoffset",
        String((-cumulativePct * circumference).toFixed(2))
      );
      circle.setAttribute("transform", "rotate(-90 90 90)");
      svg.appendChild(circle);
      cumulativePct += pct;
    });

    const centerText = document.createElementNS(ns, "text");
    centerText.setAttribute("x", "90");
    centerText.setAttribute("y", "87");
    centerText.setAttribute("text-anchor", "middle");
    centerText.setAttribute("fill", "#f1f5f9");
    centerText.setAttribute("font-size", "24");
    centerText.setAttribute("font-weight", "800");
    centerText.textContent = String(total);

    const subText = document.createElementNS(ns, "text");
    subText.setAttribute("x", "90");
    subText.setAttribute("y", "106");
    subText.setAttribute("text-anchor", "middle");
    subText.setAttribute("fill", "#94a3b8");
    subText.setAttribute("font-size", "11");
    subText.textContent = "Total Scans";

    svg.append(centerText, subText);

    const legend = document.createElement("div");
    legend.className = "donut-legend";
    segments.forEach((seg) => {
      const pct = ((seg.count / total) * 100).toFixed(1);
      const item = document.createElement("div");
      item.className = "legend-item";
      const dot = document.createElement("span");
      dot.className = "legend-dot";
      dot.style.background = seg.color;
      const txt = document.createElement("span");
      txt.textContent = `${seg.label}: ${seg.count} (${pct}%)`;
      item.append(dot, txt);
      legend.appendChild(item);
    });

    wrap.append(svg, legend);
    donutChartContainer.appendChild(wrap);
  }

  function renderTrendChart(series) {
    trendChartContainer.innerHTML = "";
    if (!series || series.length === 0) {
      const empty = document.createElement("p");
      empty.style.color = "var(--text-muted)";
      empty.textContent = "No scan history yet to plot risk score trend.";
      trendChartContainer.appendChild(empty);
      return;
    }

    const ns = "http://www.w3.org/2000/svg";
    const width = 460;
    const height = 200;
    const padLeft = 36;
    const padBottom = 26;
    const padTop = 16;
    const chartH = height - padTop - padBottom;
    const chartW = width - padLeft - 12;

    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.style.width = "100%";
    svg.style.height = "210px";

    [0, 50, 100].forEach((val) => {
      const y = padTop + chartH - (val / 100) * chartH;
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", String(padLeft));
      line.setAttribute("x2", String(width - 10));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("stroke", "rgba(148,163,184,0.16)");
      line.setAttribute("stroke-dasharray", "3 3");
      svg.appendChild(line);

      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", "4");
      lbl.setAttribute("y", String(y + 4));
      lbl.setAttribute("fill", "#64748b");
      lbl.setAttribute("font-size", "10");
      lbl.textContent = `${val}%`;
      svg.appendChild(lbl);
    });

    const slotW = chartW / Math.max(series.length, 1);
    const barW = Math.min(28, slotW * 0.62);

    series.forEach((pt, idx) => {
      const score = Math.max(0, Math.min(100, Number(pt.risk_score) || 0));
      const barH = Math.max(4, (score / 100) * chartH);
      const x = padLeft + idx * slotW + (slotW - barW) / 2;
      const y = padTop + chartH - barH;
      const color = colorToHex(classificationToColor(pt.classification));

      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", x.toFixed(1));
      rect.setAttribute("y", y.toFixed(1));
      rect.setAttribute("width", barW.toFixed(1));
      rect.setAttribute("height", barH.toFixed(1));
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", color);
      rect.setAttribute("opacity", "0.9");

      const title = document.createElementNS(ns, "title");
      title.textContent = `${pt.url} — ${score.toFixed(1)}% (${pt.risk_level || pt.classification})`;
      rect.appendChild(title);
      svg.appendChild(rect);

      const xLbl = document.createElementNS(ns, "text");
      xLbl.setAttribute("x", (x + barW / 2).toFixed(1));
      xLbl.setAttribute("y", String(height - 6));
      xLbl.setAttribute("text-anchor", "middle");
      xLbl.setAttribute("fill", "#64748b");
      xLbl.setAttribute("font-size", "10");
      xLbl.textContent = `#${pt.id}`;
      svg.appendChild(xLbl);
    });

    trendChartContainer.appendChild(svg);
  }

  function updateDashboardUI(stats) {
    const total = stats.total_scans || 0;
    const legit = stats.legitimate_count || 0;
    const phish = stats.phishing_count || 0;
    const susp = stats.suspicious_count || 0;
    const qrCount = stats.qr_scan_count || 0;

    statTotalScans.textContent = String(total);
    statQrSub.textContent = `${qrCount} QR code scan${qrCount === 1 ? "" : "s"}`;
    statLegitCount.textContent = String(legit);
    statPhishCount.textContent = String(phish);
    statSuspCount.textContent = String(susp);

    const pct = (n) => (total > 0 ? `${((n / total) * 100).toFixed(1)}% of scans` : "0% of scans");
    statLegitPct.textContent = pct(legit);
    statPhishPct.textContent = pct(phish);
    statSuspPct.textContent = pct(susp);
    avgRiskBadge.textContent = `Avg Risk: ${(stats.avg_risk_score || 0).toFixed(1)}%`;

    renderDonutChart(stats);
    renderTrendChart(stats.recent_series || []);
  }

  async function loadDashboard() {
    try {
      const res = await fetch("/api/dashboard");
      const data = await res.json();
      if (res.ok && data.dashboard) updateDashboardUI(data.dashboard);
    } catch (err) {
      console.error("Dashboard load error:", err);
    }
  }

  function openInspectModal(record) {
    inspectBody.innerHTML = "";

    const color = classificationToColor(record.classification);
    const riskLevel = inferRiskLevel(record);

    const badgeRow = document.createElement("div");
    badgeRow.className = "badge-row";
    const badge = document.createElement("span");
    badge.className = `status-badge badge-${color}`;
    badge.textContent = `${riskLevel} Risk — ${record.classification} (${Number(record.risk_score).toFixed(1)}%)`;
    const src = document.createElement("span");
    src.className = "source-pill";
    src.textContent = record.source_type === "qr" ? "QR Code" : "URL";
    badgeRow.append(badge, src);

    const urlBox = document.createElement("div");
    urlBox.className = "scanned-url-box";
    const lbl = document.createElement("span");
    lbl.className = "scanned-url-label";
    lbl.textContent = `Scanned at ${record.scanned_at} (non-clickable):`;
    const code = document.createElement("code");
    code.className = "scanned-url-code";
    code.textContent = record.url;
    urlBox.append(lbl, code);

    inspectBody.append(badgeRow, urlBox);

    if (record.gemini_analysis && record.gemini_analysis.status === "ok") {
      const gemHeading = document.createElement("h4");
      gemHeading.textContent = "Google Gemini AI Explanation";
      const gemBox = document.createElement("div");
      gemBox.className = "gemini-body";
      renderGeminiAnalysis(gemBox, record.gemini_analysis);
      inspectBody.append(gemHeading, gemBox);
    }

    const reasonsHeading = document.createElement("h4");
    reasonsHeading.textContent = "Detected URL Characteristics";
    const reasonsUl = document.createElement("ul");
    reasonsUl.className = "reasons-list";
    renderReasons(reasonsUl, record.reasons || []);

    const telHeading = document.createElement("h4");
    telHeading.textContent = "Extracted Feature Summary";
    const telGrid = document.createElement("div");
    telGrid.className = "telemetry-grid";
    renderTelemetryItems(telGrid, record.feature_summary || {});

    inspectBody.append(reasonsHeading, reasonsUl, telHeading, telGrid);
    inspectModal.classList.remove("hidden");
  }

  function renderHistoryTable() {
    const q = state.searchQuery.trim().toLowerCase();
    const filtered = state.history.filter((row) => {
      const matchesFilter =
        state.activeFilter === "All" || row.classification === state.activeFilter;
      const matchesSearch = !q || row.url.toLowerCase().includes(q);
      return matchesFilter && matchesSearch;
    });

    historyTableBody.innerHTML = "";
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "empty-cell";
      td.textContent =
        state.history.length === 0
          ? "No scans recorded yet. Scan a URL or QR code above to begin."
          : "No matching records for the current filter.";
      tr.appendChild(td);
      historyTableBody.appendChild(tr);
      return;
    }

    filtered.forEach((row) => {
      const tr = document.createElement("tr");
      const color = classificationToColor(row.classification);
      const riskLevel = inferRiskLevel(row);

      const urlTd = document.createElement("td");
      urlTd.className = "url-cell";
      urlTd.title = row.url;
      urlTd.textContent = row.url;

      const srcTd = document.createElement("td");
      const srcPill = document.createElement("span");
      srcPill.className = "source-pill";
      srcPill.textContent = row.source_type === "qr" ? "QR" : "URL";
      srcTd.appendChild(srcPill);

      const classTd = document.createElement("td");
      classTd.textContent = row.classification;

      const riskTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `status-badge badge-${color}`;
      badge.style.marginBottom = "0";
      badge.textContent = riskLevel;
      riskTd.appendChild(badge);

      const scoreTd = document.createElement("td");
      scoreTd.style.fontWeight = "700";
      scoreTd.style.color = colorToHex(color);
      scoreTd.textContent = `${Number(row.risk_score).toFixed(1)}%`;

      const httpsTd = document.createElement("td");
      httpsTd.textContent = row.uses_https ? "HTTPS" : "Non-HTTPS";
      httpsTd.style.color = row.uses_https ? "var(--green)" : "var(--yellow)";

      const timeTd = document.createElement("td");
      timeTd.style.color = "var(--text-secondary)";
      timeTd.textContent = row.scanned_at;

      const actTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-secondary btn-sm";
      btn.textContent = "Inspect";
      btn.addEventListener("click", () => openInspectModal(row));
      actTd.appendChild(btn);

      tr.append(urlTd, srcTd, classTd, riskTd, scoreTd, httpsTd, timeTd, actTd);
      historyTableBody.appendChild(tr);
    });
  }

  async function loadHistory() {
    try {
      const res = await fetch("/api/history?limit=100");
      const data = await res.json();
      if (res.ok && Array.isArray(data.history)) {
        state.history = data.history;
        renderHistoryTable();
      }
    } catch (err) {
      console.error("History load error:", err);
    }
  }

  function renderModelVisuals(metrics) {
    if (!metrics) return;
    const cmContainer = document.getElementById("confusionMatrixContainer");
    const fiContainer = document.getElementById("featureImportanceContainer");

    const cm = metrics.confusion_matrix || {};
    cmContainer.innerHTML = "";
    const cmItems = [
      { count: cm.tn ?? 0, label: "True Negative (Legitimate -> Legitimate)", cls: "cm-good" },
      { count: cm.fp ?? 0, label: "False Positive (Legitimate -> Phishing)", cls: "cm-err" },
      { count: cm.fn ?? 0, label: "False Negative (Phishing -> Legitimate)", cls: "cm-err" },
      { count: cm.tp ?? 0, label: "True Positive (Phishing -> Phishing)", cls: "cm-good" },
    ];
    cmItems.forEach((cell) => {
      const div = document.createElement("div");
      div.className = `cm-cell ${cell.cls}`;
      const num = document.createElement("span");
      num.className = "cm-count";
      num.textContent = Number(cell.count).toLocaleString();
      const lbl = document.createElement("span");
      lbl.className = "cm-label";
      lbl.textContent = cell.label;
      div.append(num, lbl);
      cmContainer.appendChild(div);
    });

    fiContainer.innerHTML = "";
    const topFeatures = metrics.top_features || [];
    const maxImp = topFeatures.length ? Math.max(...topFeatures.map((f) => f.importance)) : 1;
    topFeatures.slice(0, 8).forEach((feat) => {
      const row = document.createElement("div");
      row.className = "imp-row";

      const name = document.createElement("span");
      name.className = "imp-name";
      name.textContent = feat.name;

      const track = document.createElement("div");
      track.className = "imp-bar-track";
      const fill = document.createElement("div");
      fill.className = "imp-bar-fill";
      fill.style.width = `${((feat.importance / maxImp) * 100).toFixed(1)}%`;
      track.appendChild(fill);

      const val = document.createElement("span");
      val.className = "imp-val";
      val.textContent = `${(feat.importance * 100).toFixed(1)}%`;

      row.append(name, track, val);
      fiContainer.appendChild(row);
    });
  }

  function setupScrollSpy() {
    const sections = Array.from(document.querySelectorAll(".section-block"));
    const navButtons = Array.from(document.querySelectorAll(".nav-btn"));
    if (!("IntersectionObserver" in window) || !sections.length) return;

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const id = entry.target.id;
            navButtons.forEach((b) =>
              b.classList.toggle("active", b.getAttribute("data-section") === id)
            );
          }
        });
      },
      { rootMargin: "-35% 0px -55% 0px", threshold: 0.01 }
    );

    sections.forEach((sec) => observer.observe(sec));
  }

  // Event Listeners
  tabUrlBtn.addEventListener("click", () => switchScannerMode("url"));
  tabQrBtn.addEventListener("click", () => switchScannerMode("qr"));

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    submitScan(urlInput.value);
  });

  urlInput.addEventListener("input", () => {
    clearInputBtn.classList.toggle("hidden", !urlInput.value.length);
    if (!scanError.classList.contains("hidden")) clearError();
  });

  clearInputBtn.addEventListener("click", () => {
    urlInput.value = "";
    clearInputBtn.classList.add("hidden");
    clearError();
    urlInput.focus();
  });

  document.querySelectorAll(".sample-chip").forEach((chip) => {
    if (chip.tagName === "A") return; // download chips
    chip.addEventListener("click", () => {
      const sampleUrl = chip.getAttribute("data-sample") || "";
      urlInput.value = sampleUrl;
      clearInputBtn.classList.remove("hidden");
      submitScan(sampleUrl);
    });
  });

  // QR Upload & Live Camera Events
  qrFileInput.addEventListener("change", (e) => {
    const file = e.target.files?.[0] || null;
    handleQrFileSelection(file);
  });

  qrDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    qrDropzone.classList.add("dragover");
  });

  qrDropzone.addEventListener("dragleave", () => {
    qrDropzone.classList.remove("dragover");
  });

  qrDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    qrDropzone.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0] || null;
    if (file) handleQrFileSelection(file);
  });

  clearQrBtn.addEventListener("click", () => {
    qrFileInput.value = "";
    handleQrFileSelection(null);
  });

  qrForm.addEventListener("submit", (e) => {
    e.preventDefault();
    submitQrFile(state.selectedQrFile);
  });

  toggleCameraBtn.addEventListener("click", () => {
    if (state.cameraStream) {
      stopCamera();
    } else {
      startCamera();
    }
  });
  captureCameraBtn.addEventListener("click", captureCameraFrame);
  stopCameraBtn.addEventListener("click", stopCamera);

  downloadReportBtn.addEventListener("click", downloadLatestReport);
  exportCsvBtn.addEventListener("click", exportHistoryCsv);

  // Assistant Events
  askAssistantBtn.addEventListener("click", () => {
    const assistantEl = document.getElementById("assistant");
    if (assistantEl) assistantEl.scrollIntoView({ behavior: "smooth" });
    if (state.latestScan) {
      chatInput.value = `Explain the risks and safety steps for the ${state.latestScan.risk_level} risk link I just scanned.`;
      chatInput.focus();
    }
  });

  chatForm.addEventListener("submit", (e) => {
    e.preventDefault();
    sendChatMessage(chatInput.value);
  });

  document.querySelectorAll(".prompt-chip[data-prompt]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const promptText = chip.getAttribute("data-prompt") || "";
      if (promptText) sendChatMessage(promptText);
    });
  });

  prefillMsgBtn.addEventListener("click", () => {
    chatInput.value =
      'Analyze this suspicious SMS/email message for phishing red flags: ""';
    chatInput.focus();
    const len = chatInput.value.length;
    chatInput.setSelectionRange(len - 1, len - 1);
  });

  clearChatBtn.addEventListener("click", () => {
    state.chatHistory = [];
    chatError.classList.add("hidden");
    chatMessages.innerHTML = "";
    appendChatBubble(
      "assistant",
      "Started a fresh cybersecurity session. Ask me anything about phishing URLs, QR code scams, passwords, or your latest scan."
    );
  });

  // Navigation, History & Modal Events
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const targetId = btn.getAttribute("data-section");
      const el = document.getElementById(targetId);
      if (el) el.scrollIntoView({ behavior: "smooth" });
    });
  });

  document.querySelectorAll(".filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.activeFilter = pill.getAttribute("data-filter") || "All";
      renderHistoryTable();
    });
  });

  historySearch.addEventListener("input", (e) => {
    state.searchQuery = e.target.value || "";
    renderHistoryTable();
  });

  refreshDashboardBtn.addEventListener("click", () => {
    loadDashboard();
    showToast("Dashboard statistics refreshed");
  });

  clearHistoryBtn.addEventListener("click", () => {
    confirmModal.classList.remove("hidden");
  });

  cancelClearBtn.addEventListener("click", () => {
    confirmModal.classList.add("hidden");
  });

  confirmClearBtn.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/history", { method: "DELETE" });
      const data = await res.json();
      if (res.ok) {
        state.history = [];
        renderHistoryTable();
        if (data.dashboard) updateDashboardUI(data.dashboard);
        showToast(data.message || "Scan history cleared");
      }
    } finally {
      confirmModal.classList.add("hidden");
    }
  });

  closeInspectBtn.addEventListener("click", () => {
    inspectModal.classList.add("hidden");
  });

  [confirmModal, inspectModal].forEach((modal) => {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.add("hidden");
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      confirmModal.classList.add("hidden");
      inspectModal.classList.add("hidden");
    }
  });

  // Initial Load
  renderModelVisuals(window.PHISHGUARD_METRICS);
  setupScrollSpy();
  loadDashboard();
  loadHistory();
})();
