// For deployment, define window.CYVORA_API_URL before this script is loaded.
// Local development keeps using Flask on port 5000.
const API_BASE_URL = window.CYVORA_API_URL || "http://127.0.0.1:5000";
const API_URL = `${API_BASE_URL.replace(/\/$/, "")}/analyze`;

const tabs = document.querySelectorAll(".tab");
const panels = document.querySelectorAll(".input-panel");

const analyzeButton = document.getElementById("analyzeButton");
const loadingState = document.getElementById("loadingState");
const errorMessage = document.getElementById("errorMessage");

const messageInput = document.getElementById("messageInput");
const urlInput = document.getElementById("urlInput");
const qrInput = document.getElementById("qrInput");

const fileSelected = document.getElementById("fileSelected");
const uploadArea = document.getElementById("uploadArea");

const resultsSection = document.getElementById("resultsSection");
const resultsContent = document.getElementById("resultsContent");
const resetButton = document.getElementById("resetButton");

let currentType = "message";


// ------------------------------------
// SWITCH SCANNER MODES
// ------------------------------------

tabs.forEach(tab => {

    tab.addEventListener("click", () => {

        tabs.forEach(item => item.classList.remove("active"));
        panels.forEach(panel => panel.classList.remove("active"));

        tab.classList.add("active");

        currentType = tab.dataset.type;

        document.getElementById(
            `${currentType}-panel`
        ).classList.add("active");

        clearError();
    });

});


// ------------------------------------
// QR FILE SELECTION
// ------------------------------------

qrInput.addEventListener("change", () => {

    const file = qrInput.files[0];

    if (!file) {
        fileSelected.textContent = "";
        return;
    }

    fileSelected.textContent = `Selected: ${file.name}`;

});


// Drag and drop support

uploadArea.addEventListener("dragover", event => {
    event.preventDefault();
    uploadArea.classList.add("dragging");
});

uploadArea.addEventListener("dragleave", () => {
    uploadArea.classList.remove("dragging");
});

uploadArea.addEventListener("drop", event => {

    event.preventDefault();
    uploadArea.classList.remove("dragging");

    const file = event.dataTransfer.files[0];

    if (!file) return;

    if (!["image/png", "image/jpeg", "image/bmp"].includes(file.type)) {
        showError("Please upload a PNG, JPG, JPEG or BMP image.");
        return;
    }

    const transfer = new DataTransfer();
    transfer.items.add(file);

    qrInput.files = transfer.files;
    fileSelected.textContent = `Selected: ${file.name}`;

    clearError();

});


// ------------------------------------
// ANALYZE INPUT
// ------------------------------------

analyzeButton.addEventListener("click", analyzeInput);


async function analyzeInput(event) {
    if (event) event.preventDefault();

    clearError();

    // Read the currently active scanner tab.
    const activeTab = document.querySelector(".tab.active");
    const selectedType = activeTab?.dataset.type;

    if (!selectedType) {
        showError("Please select an input type.");
        return;
    }

    const formData = new FormData();
    formData.append("type", selectedType);

    if (selectedType === "message") {
        const content = messageInput.value.trim();

        if (!content) {
            showError("Please enter a message to analyze.");
            return;
        }

        formData.append("content", content);
    }
    else if (selectedType === "url") {
        const content = urlInput.value.trim();

        if (!content) {
            showError("Please enter a URL to analyze.");
            return;
        }

        formData.append("content", content);
    }
    else if (selectedType === "qr") {
        const file = qrInput.files[0];

        if (!file) {
            showError("Please select a QR code image first.");
            return;
        }

        formData.append("file", file);
    }

    analyzeButton.disabled = true;
    loadingState.classList.add("show");

    try {
        console.log("CYVORA sending:", selectedType);

        const response = await fetch(API_URL, {
            method: "POST",
            body: formData
        });

        const responseText = await response.text();
        console.log("CYVORA HTTP status:", response.status);

        let result;

        try {
            result = JSON.parse(responseText);
        } catch {
            throw new Error("Backend returned an invalid response.");
        }

        console.log("CYVORA received:", result);

        if (!response.ok) {
            throw new Error(result.error || "Analysis request failed.");
        }

        if (result.error) {
            throw new Error(result.error);
        }

        if (selectedType === "qr" && !result.qr_result) {
            throw new Error(
                "QR response is missing. Please check the backend analyzer."
            );
        }

        displayResults(result);

    } catch (error) {
        console.error("CYVORA error:", error);

        showError(
            error.message.includes("Failed to fetch")
                ? "Cannot connect to CYVORA backend. Make sure Flask is running."
                : error.message
        );

    } finally {
        analyzeButton.disabled = false;
        loadingState.classList.remove("show");
    }
}


// ------------------------------------
// DISPLAY RESULTS
// ------------------------------------

function displayResults(result) {
    console.log("CYVORA QR RESPONSE:", result);

    resultsContent.replaceChildren();

    const analysis = result.analysis;
    const explanation = result.explanation;
    const qrResult = result.qr_result;

    // Handle QR decoding errors
    if (!analysis) {

        const card = createCard();

        addHeading(card, "QR CODE RESULT");

        if (qrResult) {

            addBadge(card, qrResult.risk_level || "Unknown");

            if (qrResult.decoded_content) {
                addText(card, "Decoded content", qrResult.decoded_content);
            }

            if (qrResult.message) {
                addText(card, "Result", qrResult.message);
            }

            addText(card, "Status", qrResult.status || "Unknown");

            if (qrResult.disclaimer) {
                addNote(card, qrResult.disclaimer);
            }

        }

        resultsContent.appendChild(card);

        showResultsSection();
        return;
    }


    // ------------------------------------
    // MAIN RISK REPORT
    // ------------------------------------

    const mainCard = createCard();

    const heading = document.createElement("div");
    heading.className = "report-top";

    const title = document.createElement("h3");
    title.textContent = `${result.input_type || "Security"} Analysis`;

    heading.appendChild(title);
    heading.appendChild(makeBadge(analysis.risk_level));

    mainCard.appendChild(heading);


    // Risk score

    if (Number.isFinite(Number(analysis.risk_score))) {

        const scoreRow = document.createElement("div");
        scoreRow.className = "score-row";

        const score = document.createElement("span");
        score.className = "score-number";
        score.textContent = analysis.risk_score;

        const outOf = document.createElement("span");
        outOf.className = "score-outof";
        outOf.textContent = "/ 100";

        scoreRow.append(score, outOf);
        mainCard.appendChild(scoreRow);

        const track = document.createElement("div");
        track.className = "score-track";

        const fill = document.createElement("div");
        fill.className = "score-fill";

        const scoreValue = Math.max(
            0,
            Math.min(100, Number(analysis.risk_score))
        );

        fill.style.width = `${scoreValue}%`;

        track.appendChild(fill);
        mainCard.appendChild(track);

    }


    if (explanation?.summary) {
        addText(mainCard, "Overview", explanation.summary, true);
    }

    if (qrResult?.decoded_content) {
        addText(mainCard, "Decoded QR content", qrResult.decoded_content);
    }

    resultsContent.appendChild(mainCard);


    // ------------------------------------
    // 01 — LOCAL SECURITY ANALYSIS
    // ------------------------------------

    const localCard = createCard();

    addHeading(localCard, "01 — LOCAL SECURITY ANALYSIS");

    const localIndicators = (analysis.indicators || []).filter(item =>
        item.source !== "URLhaus" &&
        item.type !== "Known malware record"
    );

    if (localIndicators.length === 0) {

        addText(
            localCard,
            "Result",
            "No configured warning signs were detected."
        );

    } else {

        const warningList = document.createElement("ul");
        warningList.className = "warning-list";

        localIndicators.forEach(warning => {

            const item = document.createElement("li");

            const marker = document.createElement("span");
            marker.className = "warning-marker";
            marker.textContent = "◆";

            const content = document.createElement("span");

            content.textContent =
                `${warning.type || "Warning"}: ${warning.detail || "Warning detected"} (${warning.severity || "unknown"} severity)`;

            item.append(marker, content);
            warningList.appendChild(item);

        });

        localCard.appendChild(warningList);

    }

    addText(
        localCard,
        "Detection method",
        "CYVORA local rule-based analysis"
    );

    resultsContent.appendChild(localCard);


    // ------------------------------------
    // 02 — THREAT INTELLIGENCE
    // ------------------------------------

    const threatCard = createCard();

    addHeading(threatCard, "02 — THREAT INTELLIGENCE");

    const urlEntries = Array.isArray(analysis.url_analysis)
        ? analysis.url_analysis
        : [];

    let threatResults = [];

    // Direct URL scan
    if (analysis.urlhaus) {

        threatResults.push({
            url: urlEntries[0]?.url ||
                qrResult?.decoded_content ||
                "Scanned URL",

            result: analysis.urlhaus
        });

    } else {

        // Message scan
        threatResults = urlEntries.map(item => ({

            url: item.url || "Detected URL",

            result: item.urlhaus || {
                status: "Unavailable",
                message: "No threat intelligence result is available."
            }

        }));

    }


    if (threatResults.length === 0) {

        addText(
            threatCard,
            "Result",
            "No URL was available for threat intelligence checking."
        );

    } else {

        threatResults.forEach((entry, index) => {

            const threat = entry.result || {};

            addText(
                threatCard,
                `URL ${index + 1}`,
                entry.url
            );

            addText(
                threatCard,
                "URLhaus status",
                threat.status || "Unavailable"
            );

            addText(
                threatCard,
                "Details",
                threat.message || "No additional information available."
            );

            if (threat.threat) {
                addText(threatCard, "Threat type", threat.threat);
            }

            if (threat.date_added) {
                addText(threatCard, "Date added", threat.date_added);
            }

            if (Array.isArray(threat.tags) && threat.tags.length > 0) {
                addText(
                    threatCard,
                    "Tags",
                    threat.tags.join(", ")
                );
            }

        });

    }

    addNote(
        threatCard,
        "No Record means URLhaus found no matching record. It does not guarantee that a URL is safe."
    );

    resultsContent.appendChild(threatCard);


    // ------------------------------------
    // 03 — AI EXPLANATION
    // ------------------------------------

    const aiCard = createCard();

    addHeading(aiCard, "03 — AI EXPLANATION");

    const aiStatus = explanation?.ai_status || "Unavailable";

    addText(
        aiCard,
        "AI service",
        aiStatus === "Gemini"
            ? "Gemini AI connected"
            : aiStatus === "Fallback"
                ? "Rule-based fallback explanation"
                : aiStatus
    );


    if (explanation?.summary) {
        addText(aiCard, "Summary", explanation.summary, true);
    }


    const aiWarnings = explanation?.detected_warnings || [];

    if (aiWarnings.length > 0) {

        addHeading(aiCard, "Warning explanations");

        aiWarnings.forEach(warning => {

            addText(
                aiCard,
                warning.indicator || "Warning",
                warning.explanation || "No explanation available."
            );

        });

    }


    // Safety recommendations

    const recommendations = explanation?.recommendations || [];

    if (recommendations.length > 0) {

        addHeading(aiCard, "SAFETY RECOMMENDATIONS");

        const recommendationList = document.createElement("ul");
        recommendationList.className = "recommendation-list";

        recommendations.forEach(recommendation => {

            const item = document.createElement("li");

            const marker = document.createElement("span");
            marker.className = "recommendation-marker";
            marker.textContent = "✓";

            const text = document.createElement("span");
            text.textContent = recommendation;

            item.append(marker, text);

            recommendationList.appendChild(item);

        });

        aiCard.appendChild(recommendationList);

    }


    if (explanation?.limitations) {
        addNote(aiCard, explanation.limitations);
    }

    resultsContent.appendChild(aiCard);


    // ------------------------------------
    // ADDITIONAL ANALYSIS DETAILS
    // ------------------------------------

    const detailsCard = createCard();

    addHeading(detailsCard, "ANALYSIS DETAILS");

    if (analysis.scoring_method) {
        addText(
            detailsCard,
            "Scoring method",
            analysis.scoring_method
        );
    }

    if (analysis.total_urls_found !== undefined) {
        addText(
            detailsCard,
            "URLs detected",
            analysis.total_urls_found
        );
    }

    if (analysis.disclaimer) {
        addNote(detailsCard, analysis.disclaimer);
    }

    if (qrResult?.disclaimer) {
        addNote(detailsCard, qrResult.disclaimer);
    }

    resultsContent.appendChild(detailsCard);

    showResultsSection();

}


// ------------------------------------
// REUSABLE DISPLAY FUNCTIONS
// ------------------------------------

function createCard() {

    const card = document.createElement("div");
    card.className = "report-card";

    return card;

}


function addHeading(parent, text) {

    const heading = document.createElement("h3");
    heading.className = "report-subtitle";
    heading.textContent = text;

    parent.appendChild(heading);

}


function addText(parent, label, value, isSummary = false) {

    const container = document.createElement("div");

    container.className = isSummary
        ? "report-summary"
        : "result-details";

    const title = document.createElement("strong");
    title.textContent = `${label}: `;

    const content = document.createElement("span");
    content.textContent = String(value);

    container.append(title, content);

    parent.appendChild(container);

}


function addNote(parent, text) {

    const note = document.createElement("div");
    note.className = "report-note";
    note.textContent = text;

    parent.appendChild(note);

}


function makeBadge(risk) {

    const badge = document.createElement("span");
    badge.className = "risk-badge";

    const level = String(risk || "Unknown").toLowerCase();

    if (level === "high") {
        badge.classList.add("risk-high");
    }

    else if (level === "medium") {
        badge.classList.add("risk-medium");
    }

    else if (level === "low") {
        badge.classList.add("risk-low");
    }

    else {
        badge.classList.add("risk-unknown");
    }

    badge.textContent = `${risk || "Unknown"} risk`;

    return badge;

}


function addBadge(parent, risk) {
    parent.appendChild(makeBadge(risk));
}


// ------------------------------------
// RESULTS AND ERRORS
// ------------------------------------

function showResultsSection() {

    resultsSection.hidden = false;

    setTimeout(() => {

        resultsSection.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    }, 100);

}


function showError(message) {

    errorMessage.textContent = message;
    errorMessage.classList.add("show");

}


function clearError() {

    errorMessage.textContent = "";
    errorMessage.classList.remove("show");

}


// ------------------------------------
// RESET SCANNER
// ------------------------------------

resetButton.addEventListener("click", () => {

    resultsSection.hidden = true;
    resultsContent.replaceChildren();

    messageInput.value = "";
    urlInput.value = "";
    qrInput.value = "";

    fileSelected.textContent = "";

    clearError();

    document.getElementById("scanner").scrollIntoView({
        behavior: "smooth"
    });

});



