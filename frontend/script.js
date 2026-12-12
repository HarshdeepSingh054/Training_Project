// ==========================================
// AI HEALTH CHECKER - FRONTEND SCRIPT
// ==========================================

const API_URL = "http://127.0.0.1:5000";

// ==========================================
// RECENT SYSTEM EVENTS / ACTIVITY LOG
// ==========================================

function addActivityEvent(
    eventName,
    result,
    icon = "fa-circle-check"
) {

    const events =
        JSON.parse(
            localStorage.getItem(
                "activityEvents"
            ) || "[]"
        );

    const now =
        new Date();

    const event = {
        time:
            now.toLocaleTimeString(),
        date:
            now.toLocaleDateString(),
        event:
            eventName,
        result:
            result,
        icon:
            icon
    };

    events.unshift(event);

    // Keep only the latest 10 events
    const recentEvents =
        events.slice(0, 10);

    localStorage.setItem(
        "activityEvents",
        JSON.stringify(
            recentEvents
        )
    );

    displayActivityEvents();
}


// ==========================================
// DISPLAY ACTIVITY EVENTS
// ==========================================

function displayActivityEvents() {

    const events =
        JSON.parse(
            localStorage.getItem(
                "activityEvents"
            ) || "[]"
        );

    const eventContainer =
        document.querySelector(
            ".empty-events"
        );

    if (!eventContainer) {
        return;
    }

    if (events.length === 0) {

        eventContainer.innerHTML = `
            <i class="fa-solid fa-list-check"></i>

            <p>
                No system events recorded yet
            </p>

            <span>
                Run a scan to begin monitoring your computer.
            </span>
        `;

        return;
    }

    eventContainer.innerHTML =
        events.map(
            (item) => `
                <div
                    style="
                        display:flex;
                        align-items:center;
                        gap:15px;
                        padding:12px 0;
                        border-bottom:1px solid #243247;
                    "
                >

                    <i
                        class="fa-solid ${item.icon}"
                        style="font-size:18px;"
                    ></i>

                    <div style="flex:1;">

                        <strong>
                            ${item.event}
                        </strong>

                        <div
                            style="
                                font-size:13px;
                                opacity:0.7;
                                margin-top:4px;
                            "
                        >
                            ${item.result}
                        </div>

                    </div>

                    <small>
                        ${item.time}
                    </small>

                </div>
            `
        ).join("");
}


// ==========================================
// LOAD SAVED ACTIVITY EVENTS
// ==========================================

displayActivityEvents();


// ==========================================
// UPDATE SYSTEM HEALTH
// ==========================================

async function loadSystemHealth() {

    try {

        const response =
            await fetch(
                `${API_URL}/api/health`
            );

        const data =
            await response.json();


        console.log(
            "System Health:",
            data
        );


        // CPU
        document.getElementById(
            "cpuValue"
        ).textContent =
            Number(data.cpu).toFixed(1);


        document.getElementById(
            "cpuProgress"
        ).style.width =
            `${data.cpu}%`;


        // RAM
        document.getElementById(
            "ramValue"
        ).textContent =
            Number(data.ram).toFixed(1);


        document.getElementById(
            "ramProgress"
        ).style.width =
            `${data.ram}%`;


        // STORAGE
        document.getElementById(
            "storageValue"
        ).textContent =
            Number(data.storage).toFixed(1);


        document.getElementById(
            "storageProgress"
        ).style.width =
            `${data.storage}%`;


        // HEALTH SCORE
        let healthScore = 100;


        if (data.cpu > 80) {

            healthScore -= 20;

        }


        if (data.ram > 80) {

            healthScore -= 20;

        }


        if (data.storage > 90) {

            healthScore -= 20;

        }


        // OVERALL STATUS
        const overallStatus =
            document.getElementById(
                "overallStatus"
            );


        const healthMessage =
            document.getElementById(
                "healthMessage"
            );


        if (healthScore >= 80) {

            overallStatus.textContent =
                "System Health: GOOD";


            healthMessage.textContent =
                "Your computer is currently operating normally.";

        }

        else if (healthScore >= 60) {

            overallStatus.textContent =
                "System Health: ATTENTION";


            healthMessage.textContent =
                "Some system resources require attention.";

        }

        else {

            overallStatus.textContent =
                "System Health: WARNING";


            healthMessage.textContent =
                "Your computer may require immediate attention.";

        }


    }

    catch (error) {

        console.error(

            "Health API Error:",

            error

        );


        document.getElementById(
            "overallStatus"
        ).textContent =
            "Backend Offline";


        document.getElementById(
            "healthMessage"
        ).textContent =
            "Please make sure the Flask backend is running.";

    }

}


// ==========================================
// UPDATE SECURITY INFORMATION
// ==========================================

async function loadSecurityData() {

    try {

        const response =
            await fetch(
                `${API_URL}/api/security`
            );


        const data =
            await response.json();


        console.log(

            "Security Data:",

            data

        );


        // SECURITY SCORE
        let securityScore = 100;


        securityScore -=
            data.suspicious_count * 20;


        if (securityScore < 0) {

            securityScore = 0;

        }


        document.getElementById(
            "securityScore"
        ).textContent =
            securityScore;


        document.getElementById(
            "securityProgress"
        ).style.width =
            `${securityScore}%`;


        // THREAT STATUS
        document.getElementById(
            "threatStatus"
        ).textContent =
            data.security_status;


        // PROCESS STATUS
        document.getElementById(
            "processStatus"
        ).textContent =
            `${data.total_processes} processes monitored`;


        // SECURITY ITEMS
        const securityItems =
            document.querySelectorAll(
                ".security-item"
            );


        if (securityItems.length >= 1) {

            securityItems[0]
                .querySelector("b")
                .textContent =
                data.suspicious_count;

        }


        if (securityItems.length >= 2) {

            securityItems[1]
                .querySelector("b")
                .textContent =
                data.suspicious_count;

        }


        if (securityItems.length >= 3) {

            securityItems[2]
                .querySelector("b")
                .textContent =
                "NORMAL";

        }


        // ACCESS MONITORING
const accessResponse =
    await fetch(
        `${API_URL}/api/access`
    );

const accessData =
    await accessResponse.json();

console.log(
    "Access Data:",
    accessData
);

const accessStatus =
    document.getElementById(
        "accessStatus"
    );

if (
    accessData.access_status ===
    "MULTIPLE SESSIONS DETECTED"
) {

    accessStatus.textContent =
        `⚠️ ${accessData.access_status}`;

}
else {

    accessStatus.textContent =
        `✓ Access Normal (${accessData.current_user})`;

}


    }

    catch (error) {

        console.error(

            "Security API Error:",

            error

        );

    }

}


// ==========================================
// FULL SYSTEM SCAN
// ==========================================

// ==========================================
// INVESTIGATION DASHBOARD
// ==========================================

async function loadInvestigationDashboard() {

    try {

        const [summaryResponse, timelineResponse] = await Promise.all([
            fetch(`${API_URL}/api/investigation-summary`),
            fetch(`${API_URL}/api/incident-timeline?limit=500`)
        ]);

        if (!summaryResponse.ok || !timelineResponse.ok) {
            throw new Error("API request failed");
        }

        const summary = await summaryResponse.json();
        const timeline = await timelineResponse.json();

        if (!summary.success || !timeline.success) {
            throw new Error("API returned an error");
        }

        // Update summary cards
        document.getElementById("investigationTotal").textContent =
            summary.total_investigations ?? 0;

        document.getElementById("processNetworkCount").textContent =
            summary.investigation_types?.PROCESS_NETWORK ?? 0;

        document.getElementById("processStartupCount").textContent =
            summary.investigation_types?.PROCESS_STARTUP ?? 0;

        document.getElementById("observationCount").textContent =
            summary.risk_level_counts?.OBSERVATION ?? 0;


        // Update timeline
        const container = document.getElementById("recentTimeline");

        container.replaceChildren();

        const events = Array.isArray(timeline.timeline)
            ? timeline.timeline
            : [];

        const recentEvents = events.slice(-8).reverse();

        if (recentEvents.length === 0) {
            container.textContent = "No security observations recorded yet.";
            return;
        }

        recentEvents.forEach(event => {

            const row = document.createElement("div");
            row.style.padding = "14px";
            row.style.marginBottom = "10px";
            row.style.border = "1px solid #243247";
            row.style.borderRadius = "10px";

            const title = document.createElement("strong");
            title.textContent = event.event_type || "Security Observation";
            title.style.display = "block";
            title.style.marginBottom = "6px";

            const process = document.createElement("div");
            process.textContent =
                `Process: ${event.process_name || "Unknown"} | PID: ${event.pid ?? "N/A"}`;

            const network = document.createElement("div");
            network.textContent = event.remote_ip
                ? `Remote: ${event.remote_ip}:${event.remote_port || ""}`
                : "Network details: Not applicable";

            const time = document.createElement("div");

            if (event.event_time) {
                const parsedTime = new Date(event.event_time);

                time.textContent = isNaN(parsedTime.getTime())
                    ? event.event_time
                    : parsedTime.toLocaleString();
            } else {
                time.textContent = "Time unavailable";
            }

            time.style.fontSize = "13px";
            time.style.marginTop = "6px";

            row.append(title, process, network, time);
            container.appendChild(row);
        });

    } catch (error) {

        console.error("Investigation dashboard error:", error);

        const container = document.getElementById("recentTimeline");

        if (container) {
            container.textContent =
                "Unable to load investigation data. Check Flask server and APIs.";
        }
    }
}


function exportInvestigationReport() {
    const summary = document.getElementById("investigationTotal")?.textContent || "0";
    const processNetwork = document.getElementById("processNetworkCount")?.textContent || "0";
    const processStartup = document.getElementById("processStartupCount")?.textContent || "0";
    const observations = document.getElementById("observationCount")?.textContent || "0";
    const timeline = document.getElementById("recentTimeline")?.innerText || "No timeline data available.";

    const report = `
AEGISAI - INVESTIGATION REPORT
Generated: ${new Date().toLocaleString()}

INVESTIGATION SUMMARY
Total Investigations: ${summary}
Process + Network: ${processNetwork}
Process + Startup: ${processStartup}
Observations: ${observations}

RECENT SECURITY TIMELINE
${timeline}

NOTE:
These entries are correlated security observations.
They do not necessarily represent confirmed threats.
`;

    const blob = new Blob([report], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "AegisAI_Investigation_Report.txt";
    link.click();

    URL.revokeObjectURL(url);
}


async function exportInvestigationPDF() {
    const { jsPDF } = window.jspdf;

    if (!jsPDF) {
        alert("PDF library is not loaded.");
        return;
    }

    const doc = new jsPDF();
    
    await loadInvestigationDashboard();

    const total = document.getElementById("investigationTotal")?.textContent || "0";
    const network = document.getElementById("processNetworkCount")?.textContent || "0";
    const startup = document.getElementById("processStartupCount")?.textContent || "0";
    const observations = document.getElementById("observationCount")?.textContent || "0";
    const timeline = document.getElementById("recentTimeline")?.innerText || "No timeline data available.";

    doc.setFontSize(20);
    doc.text("AEGISAI", 20, 20);

    doc.setFontSize(14);
    doc.text("Investigation Report", 20, 30);

    doc.setFontSize(10);
    doc.text("Generated: " + new Date().toLocaleString(), 20, 40);

    doc.setFontSize(13);
    doc.text("Investigation Summary", 20, 55);

    doc.setFontSize(11);
    doc.text("Total Investigations: " + total, 20, 65);
    doc.text("Process + Network: " + network, 20, 73);
    doc.text("Process + Startup: " + startup, 20, 81);
    doc.text("Observations: " + observations, 20, 89);

    doc.setFontSize(13);
    doc.text("Recent Security Timeline", 20, 105);

    doc.setFontSize(9);
    const lines = doc.splitTextToSize(timeline, 170);
    doc.text(lines, 20, 115);

    doc.save("AegisAI_Investigation_Report.pdf");
}


document.getElementById("exportInvestigationButton")?.addEventListener("click", exportInvestigationReport);
document.getElementById("exportInvestigationPDFButton")?.addEventListener("click", exportInvestigationPDF);

async function runFullScan() {

    const scanButton =
        document.getElementById("scanButton");

    const originalText =
        scanButton.innerHTML;

    try {

        scanButton.disabled = true;

        scanButton.innerHTML =
            '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';

        console.log("FULL SYSTEM SCAN STARTED");

        const response = await fetch(
            `${API_URL}/api/full-scan`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                }
            }
        );

        const data =
            await response.json();

        console.log(
            "FULL SCAN RESULT:",
            data
        );

        // ==========================================
        // ADD FULL SCAN TO ACTIVITY LOG
        // ==========================================

        addActivityEvent(
            "Full System Scan",
            `Files scanned: ${data.total_files ?? 0} | Suspicious files: ${data.suspicious_count ?? 0}`,
            data.suspicious_count > 0
                ? "fa-triangle-exclamation"
                : "fa-circle-check"
        );

        // ==========================================
        // UPDATE LAST SCAN TIME
        // ==========================================

        const lastScan =
            document.getElementById("lastScan");

        if (lastScan) {

            const now = new Date();

            lastScan.textContent =
                now.toLocaleString();

        }        

        if (!response.ok || !data.success) {

            throw new Error(
                data.error ||
                "Full system scan failed"
            );

        }


        // ==========================================
        // REFRESH DASHBOARD
        // ==========================================

        await loadSystemHealth();

        await loadSecurityData();
        updateStatistics();
        loadInvestigationDashboard();


        // ==========================================
        // UPDATE OVERALL STATUS
        // ==========================================

        const overallStatus =
            document.getElementById(
                "overallStatus"
            );

        const healthMessage =
            document.getElementById(
                "healthMessage"
            );


        // ==========================================
        // CREATE / FIND SCAN RESULT PANEL
        // ==========================================

        let scanResult =
            document.getElementById(
                "fullScanResult"
            );


        if (!scanResult) {

            scanResult =
                document.createElement("div");

            scanResult.id =
                "fullScanResult";

            scanButton.parentNode
                .insertBefore(
                    scanResult,
                    scanButton.nextSibling
                );

        }


        // ==========================================
        // BASIC SCAN INFORMATION
        // ==========================================

        const totalFiles =
            data.total_files || 0;

        const suspiciousCount =
            data.suspicious_count || 0;

        const highestThreat =
            data.highest_threat || "SAFE";


        // ==========================================
        // SUSPICIOUS FILE LIST
        // ==========================================

        let suspiciousHTML = "";


        if (
            suspiciousCount > 0 &&
            Array.isArray(
                data.suspicious_files
            )
        ) {

            suspiciousHTML =
                `
                <div style="margin-top:15px;">
                    <strong>
                        ⚠️ Suspicious Files Found
                    </strong>

                    <ul style="margin-top:8px;">
                        ${
                            data.suspicious_files
                                .map(file => {

                                    if (
                                        typeof file ===
                                        "object"
                                    ) {

                                        return `
                                        <li>
                                            ${
                                                file.file ||
                                                file.filename ||
                                                file.path ||
                                                "Unknown file"
                                            }
                                        </li>
                                        `;

                                    }

                                    return `
                                    <li>
                                        ${file}
                                    </li>
                                    `;

                                })
                                .join("")
                        }
                    </ul>
                </div>
                `;

        }
        else {

            suspiciousHTML =
                `
                <div
                    style="
                        margin-top:15px;
                        padding:12px;
                        border-radius:8px;
                    "
                >
                    ✅ No suspicious files detected.
                </div>
                `;

        }


        // ==========================================
        // DISPLAY FULL SCAN RESULT
        // ==========================================

        scanResult.innerHTML =
            `
            <div
                style="
                    margin-top:20px;
                    padding:20px;
                    border-radius:12px;
                    background:#0f172a;
                    border:1px solid #243247;
                "
            >

                <h3 style="margin-top:0;">
                    🔍 Full System Scan Result
                </h3>

                <p>
                    <strong>Files Scanned:</strong>
                    ${totalFiles}
                </p>

                <p>
                    <strong>Suspicious Files:</strong>
                    ${suspiciousCount}
                </p>

                <p>
                    <strong>Highest Threat:</strong>
                    ${highestThreat}
                </p>

                ${suspiciousHTML}

            </div>
            `;


        // ==========================================
        // OVERALL STATUS MESSAGE
        // ==========================================

        if (
            highestThreat === "HIGH"
        ) {

            overallStatus.textContent =
                "Security Status: HIGH THREAT";

            healthMessage.textContent =
                `⚠️ Full scan detected ${suspiciousCount} suspicious file(s). Immediate attention is recommended.`;

        }

        else if (
            highestThreat === "MEDIUM"
        ) {

            overallStatus.textContent =
                "Security Status: ATTENTION";

            healthMessage.textContent =
                `⚠️ Full scan detected ${suspiciousCount} suspicious file(s). Please review the detected files.`;

        }

        else if (
            highestThreat === "LOW"
        ) {

            overallStatus.textContent =
                "Security Status: LOW RISK";

            healthMessage.textContent =
                `ℹ️ Full scan detected ${suspiciousCount} low-risk file(s).`;

        }

        else {

            overallStatus.textContent =
                "Security Status: SAFE";

            healthMessage.textContent =
                "✅ Full system scan completed. No suspicious files were detected.";

        }


        // ==========================================
        // SCAN BUTTON COMPLETE
        // ==========================================

        scanButton.innerHTML =
            '<i class="fa-solid fa-check"></i> Scan Complete';

        console.log(
            "FULL SYSTEM SCAN COMPLETED"
        );

    }


    catch (error) {

        console.error(
            "FULL SCAN ERROR:",
            error
        );

        scanButton.innerHTML =
            '<i class="fa-solid fa-triangle-exclamation"></i> Scan Failed';

        alert(
            "Full system scan failed: " +
            error.message
        );

    }


    finally {

        setTimeout(
            function () {

                scanButton.innerHTML =
                    originalText;

                scanButton.disabled =
                    false;

            },
            2500
        );

    }

}


// ==========================================
// FULL SCAN BUTTON
// ==========================================

document
    .getElementById(
        "scanButton"
    )
    .addEventListener(

        "click",

        runFullScan

    );


// ==========================================
// INITIAL LOAD
// ==========================================

loadSystemHealth();

loadSecurityData();

updateStatistics();

loadInvestigationDashboard();


// ==========================================
// AUTO REFRESH
// ==========================================

setInterval(

    function () {

        loadSystemHealth();

        loadSecurityData();
        
        loadInvestigationDashboard();

    },

    5000

);


// ==========================================
// REAL-TIME SYSTEM ACTIVITY GRAPH
// ==========================================

const chartCanvas =
    document.getElementById(
        "activityChart"
    );


const chartContext =
    chartCanvas.getContext(
        "2d"
    );


let cpuHistory = [];


// CANVAS SIZE
chartCanvas.width = 700;

chartCanvas.height = 250;


// ==========================================
// DRAW GRAPH
// ==========================================

function drawActivityGraph() {

    chartContext.clearRect(

        0,

        0,

        chartCanvas.width,

        chartCanvas.height

    );


    // BACKGROUND
    chartContext.fillStyle =
        "#0f172a";


    chartContext.fillRect(

        0,

        0,

        chartCanvas.width,

        chartCanvas.height

    );


    // GRID
    chartContext.strokeStyle =
        "#243247";


    chartContext.lineWidth =
        1;


    for (

        let y = 0;

        y <= chartCanvas.height;

        y += 50

    ) {

        chartContext.beginPath();


        chartContext.moveTo(

            0,

            y

        );


        chartContext.lineTo(

            chartCanvas.width,

            y

        );


        chartContext.stroke();

    }


    // NEED AT LEAST 2 POINTS
    if (

        cpuHistory.length < 2

    ) {

        return;

    }


    // CPU LINE
    chartContext.strokeStyle =
        "#14b8a6";


    chartContext.lineWidth =
        3;


    chartContext.beginPath();


    cpuHistory.forEach(

        function (

            value,

            index

        ) {


            const x =
                index *

                (

                    chartCanvas.width /

                    (

                        cpuHistory.length - 1

                    )

                );


            const y =
                chartCanvas.height -

                (

                    value /

                    100 *

                    chartCanvas.height

                );


            if (

                index === 0

            ) {

                chartContext.moveTo(

                    x,

                    y

                );

            }

            else {

                chartContext.lineTo(

                    x,

                    y

                );

            }

        }

    );


    chartContext.stroke();


    // POINTS
    chartContext.fillStyle =
        "#2dd4bf";


    cpuHistory.forEach(

        function (

            value,

            index

        ) {


            const x =
                index *

                (

                    chartCanvas.width /

                    (

                        cpuHistory.length - 1

                    )

                );


            const y =
                chartCanvas.height -

                (

                    value /

                    100 *

                    chartCanvas.height

                );


            chartContext.beginPath();


            chartContext.arc(

                x,

                y,

                4,

                0,

                Math.PI * 2

            );


            chartContext.fill();

        }

    );

}


// ==========================================
// UPDATE ACTIVITY GRAPH
// ==========================================

async function updateActivityGraph() {

    try {

        const response =
            await fetch(

                `${API_URL}/api/health`

            );


        const data =
            await response.json();


        const cpu =
            Number(data.cpu);


        cpuHistory.push(

            cpu

        );


        // KEEP LAST 20 VALUES
        if (

            cpuHistory.length > 20

        ) {

            cpuHistory.shift();

        }


        drawActivityGraph();


    }

    catch (error) {

        console.log(

            "Graph update error:",

            error

        );

    }

}


// START GRAPH
updateActivityGraph();


// UPDATE GRAPH EVERY 3 SECONDS
setInterval(

    updateActivityGraph,

    3000

);


// ==========================================
// SUSPICIOUS FILE SCANNER
// ==========================================

const fileScanButton = document.getElementById("fileScanButton");
console.log("fileScanButton =", fileScanButton);
const scanPathInput = document.getElementById("scanPath");
const fileScanStatus = document.getElementById("fileScanStatus");
const fileScanResults = document.getElementById("fileScanResults");

if (fileScanButton) {

    fileScanButton.addEventListener("click", scanFolder);

}

async function scanFolder() {

    console.log("SCAN BUTTON CLICKED");

    const scanPath = scanPathInput.value.trim();

    if (!scanPath) {

        fileScanStatus.textContent = "Please enter a folder path.";

        fileScanResults.innerHTML =
            "<p>Please enter a valid folder path.</p>";

        return;

    }

    fileScanButton.disabled = true;

    fileScanButton.innerHTML =
        '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';

    fileScanStatus.textContent = "Scanning folder...";

    fileScanResults.innerHTML =
        "<p>Scanning files...</p>";

    try {

        const response = await fetch(

            `${API_URL}/api/scan-files`,

            {

                method: "POST",

                headers: {

                    "Content-Type": "application/json"

                },

                body: JSON.stringify({

                    path: scanPath

                })

            }

        );

        const data = await response.json();

        if (!response.ok) {

            throw new Error(

                data.error || "Scan failed"

            );

        }

        fileScanStatus.textContent =
            "Scan completed successfully.";

        if (data.suspicious_count === 0) {

            fileScanResults.innerHTML = `
                <h3>✅ No suspicious files detected.</h3>
                <p>${data.scan_path}</p>
            `;

            await loadScanHistory();
            await updateStatistics();



        }

        else {

            let resultsHTML = `
                <h3>
                    ⚠️ Suspicious Files Detected :
                    ${data.suspicious_count}
                </h3>
            `;

            data.suspicious_files.forEach(

                function(file,index){

                    const badgeColor =
                        file.threat_level === "HIGH"
                        ? "#ef4444"
                        : file.threat_level === "MEDIUM"
                        ? "#f59e0b"
                        : file.threat_level === "LOW"
                        ? "#3b82f6"
                        : "#22c55e";

                    const safePath =
                        file.file_path
                        .replace(/\\/g,"\\\\")
                        .replace(/'/g,"\\'");

                    resultsHTML += `
<div class="scan-card" id="file-${index}">

<div class="scan-header">

<h3>
<i class="fa-solid fa-file-shield"></i>
${file.file_name}
</h3>

<span class="threat-badge"
style="background:${badgeColor}">
${file.threat_level}
</span>

</div>

<div class="scan-body">

<p><strong>Threat Score</strong><br>
${file.threat_score}/100</p>

<p><strong>Reason</strong><br>
${file.reasons.join(", ")}</p>

<p><strong>Location</strong><br>
<small>${file.file_path}</small></p>

<p><strong>SHA-256</strong><br>
<small>${file.sha256 || "Unavailable"}</small></p>

<button
class="quarantine-button"
onclick="quarantineFile('${safePath}',${index})">

<i class="fa-solid fa-box-archive"></i>
Quarantine

</button>

</div>

</div>
`;

                }

            );

            fileScanResults.innerHTML =
                resultsHTML;

                console.log("Results displayed");
                
             await loadScanHistory();
            await updateStatistics();   
        }

    }

    catch(error){

        console.error(error);

        fileScanStatus.textContent =
            "Scan failed.";

        fileScanResults.innerHTML =
            `<p>${error.message}</p>`;

    }

    finally{

        fileScanButton.disabled = false;

        fileScanButton.innerHTML =
        '<i class="fa-solid fa-magnifying-glass"></i> Scan Folder';

    }

}

// ==========================================
// QUARANTINE FILE
// ==========================================

async function quarantineFile(filePath, fileIndex) {

    const confirmation = confirm(
        "Are you sure you want to move this file to quarantine?"
    );

    if (!confirmation) {
        return;
    }

    try {

        const response = await fetch(

            `${API_URL}/api/quarantine-file`,

            {

                method: "POST",

                headers: {

                    "Content-Type": "application/json"

                },

                body: JSON.stringify({

                    file_path: filePath

                })

            }

        );

        const data = await response.json();

        if (!response.ok) {

            throw new Error(

                data.message || "Quarantine failed"

            );

        }

        const fileElement = document.getElementById(
            `file-${fileIndex}`
        );

        if (fileElement) {

            fileElement.innerHTML = `

                <div style="padding:20px;color:#22c55e;font-weight:bold;">

                    <i class="fa-solid fa-circle-check"></i>

                    File successfully moved to quarantine.

                </div>

            `;

        }

        alert("File successfully moved to quarantine.");

    }

    catch(error){

        console.error("Quarantine Error:", error);

        alert("Quarantine failed: " + error.message);

    }

}

// ==========================================
// SCAN HISTORY
// ==========================================

const historyNav = document.getElementById("historyNav");
const historySection = document.getElementById("historySection");
const historyTable = document.getElementById("historyTable");

if (historyNav) {

    historyNav.addEventListener("click", function (event) {

        event.preventDefault();

        loadScanHistory();

        historySection.style.display = "block";

        historySection.scrollIntoView({

            behavior: "smooth"

        });

    });

}

async function loadScanHistory() {

    historyTable.innerHTML = "Loading history...";

    try {

        const response = await fetch(

            `${API_URL}/api/history`

        );

        const history = await response.json();

        if (history.length === 0) {

            historyTable.innerHTML = `

                <p>No scan history available.</p>

            `;

            return;

        }

        let html = `

<table class="history-table">

<thead>

<tr>

<th>Date & Time</th>

<th>Folder</th>

<th>Suspicious Files</th>

<th>Threat</th>

</tr>

</thead>

<tbody>

`;

        history.forEach(function(scan){

            let badgeColor = "#22c55e";

            if(scan.highest_threat==="HIGH"){

                badgeColor="#ef4444";

            }

            else if(scan.highest_threat==="MEDIUM"){

                badgeColor="#f59e0b";

            }

            else if(scan.highest_threat==="LOW"){

                badgeColor="#3b82f6";

            }

            html += `

<tr>

<td>${scan.scan_time}</td>

<td>${scan.scan_path}</td>

<td>${scan.suspicious_count}</td>

<td>

<span
style="
background:${badgeColor};
padding:5px 12px;
border-radius:20px;
color:white;
font-weight:bold;
">

${scan.highest_threat}

</span>

</td>

</tr>

`;

        });

        html += `

</tbody>

</table>

`;

        historyTable.innerHTML = html;

    }

    catch(error){

    console.error("History Error:", error);

    alert(error);

    historyTable.innerHTML =
        "<p>Unable to load history.</p>";

}

    updateStatistics();

}

// ==========================================
// UPDATE DASHBOARD STATISTICS
// ==========================================

async function updateStatistics() {

    try {

        const response = await fetch(
            `${API_URL}/api/history`
        );

        const history = await response.json();

        let high = 0;
        let medium = 0;
        let low = 0;

        history.forEach(function(scan){

            if(scan.highest_threat === "HIGH"){

                high++;

            }

            else if(scan.highest_threat === "MEDIUM"){

                medium++;

            }

            else if(scan.highest_threat === "LOW"){

                low++;

            }

        });

        document.getElementById("totalScans").textContent =
            history.length;

        document.getElementById("highThreats").textContent =
            high;

        document.getElementById("mediumThreats").textContent =
            medium;

        document.getElementById("lowThreats").textContent =
            low;

    }

    catch(error){

        console.error(
            "Statistics Error:",
            error
        );

    }

}

// ==========================================
// SIDEBAR NAVIGATION
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

    const navItems = document.querySelectorAll(".nav-item");

    const dashboardSections = document.querySelectorAll(
        "main > section, main > footer"
    );

    navItems.forEach((item) => {

        item.addEventListener("click", (event) => {

            event.preventDefault();

            const name =
                item.innerText.trim();

            // Remove active state
            navItems.forEach((nav) => {
                nav.classList.remove("active");
            });

            // Add active state
            item.classList.add("active");

            // ------------------------------
            // DASHBOARD
            // ------------------------------

            if (name === "Dashboard") {

                window.scrollTo({
                    top: 0,
                    behavior: "smooth"
                });

            }

            // ------------------------------
            // SECURITY SCAN
            // ------------------------------

            else if (name === "Security Scan") {

                const scanner =
                    document.querySelector(
                        ".malware-scan-card"
                    );

                if (scanner) {

                    scanner.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                }

            }

            // ------------------------------
            // PROCESSES
            // ------------------------------

            else if (name === "Processes") {

                const processSection =
                    document.querySelector(
                        "#processSection"
                    );

                if (processSection) {

                    processSection.style.display =
                        "block";

                    processSection.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                    loadProcessMonitoring();
                    loadAllProcesses();
                

                }

            }

            // ------------------------------
            // STORAGE
            // ------------------------------

            else if (name === "Storage") {

                const storageCard =
                    document.querySelector(
                        ".storage-progress"
                    );

                if (storageCard) {

                    storageCard.closest(
                        ".stat-card"
                    ).scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                }

            }

            // ------------------------------
            // SCAN HISTORY
            // ------------------------------

            else if (name === "Scan History") {

                const historySection =
                    document.getElementById(
                        "historySection"
                    );

                if (historySection) {

                    historySection.style.display =
                        "block";

                    historySection.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                }

            }

                        // ------------------------------
            // QUARANTINE
            // ------------------------------

            else if (name === "Quarantine") {

                const quarantineSection =
                    document.getElementById(
                        "quarantineSection"
                    );

                if (quarantineSection) {

                    quarantineSection.style.display =
                        "block";

                    quarantineSection.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                    loadQuarantineHistory();
                }

            }

            // ------------------------------
            // USB SCANNER
            // ------------------------------

            else if (name === "USB Scanner") {

                const usbSection =
                    document.getElementById(
                        "usbScannerSection"
                    );

                if (usbSection) {

                    usbSection.style.display =
                        "block";

                    usbSection.scrollIntoView({
                        behavior: "smooth",
                        block: "start"
                    });

                }

            }

        });

    });

});

// ==========================================
// REFRESH PROCESS MONITORING
// ==========================================

const refreshProcessesBtn =
    document.getElementById("refreshProcessesBtn");

if (refreshProcessesBtn) {
    refreshProcessesBtn.addEventListener("click", () => {
        loadProcessMonitoring();
        loadAllProcesses();
    });
}

// ==========================================
// PROCESS MONITORING
// ==========================================

async function loadProcessMonitoring() {

    const totalProcesses =
        document.getElementById("totalProcesses");

    const suspiciousProcesses =
        document.getElementById("suspiciousProcesses");

    const processSecurityStatus =
        document.getElementById("processSecurityStatus");

    const processStatusBadge =
        document.getElementById("processStatusBadge");

    const processMessage =
        document.getElementById("processMessage");

    const suspiciousProcessList =
        document.getElementById("suspiciousProcessList");

    try {

        const response = await fetch(
            `${API_URL}/api/security`
        );

        if (!response.ok) {
            throw new Error(
                "Failed to fetch process security data."
            );
        }

        const data = await response.json();

        // ----------------------------------
        // UPDATE SUMMARY
        // ----------------------------------

        totalProcesses.textContent =
            data.total_processes ?? 0;

        suspiciousProcesses.textContent =
            data.suspicious_count ?? 0;

        processSecurityStatus.textContent =
            data.security_status ?? "UNKNOWN";

        processStatusBadge.textContent =
            data.security_status ?? "UNKNOWN";

        // ----------------------------------
        // UPDATE MESSAGE
        // ----------------------------------

        if (data.suspicious_count > 0) {

            processMessage.textContent =
                `${data.suspicious_count} suspicious process(es) detected. Please review the processes below.`;

            processStatusBadge.className =
                "status-badge danger";

        }
        else {

            processMessage.textContent =
                "No suspicious processes detected. Your running processes appear normal.";

            processStatusBadge.className =
                "status-badge safe";

        }

        // ----------------------------------
        // DISPLAY SUSPICIOUS PROCESSES
        // ----------------------------------

        suspiciousProcessList.innerHTML = "";

        if (
            data.suspicious_processes &&
            data.suspicious_processes.length > 0
        ) {

            data.suspicious_processes.forEach(
                (process) => {

                    const processCard =
    document.createElement("div");

processCard.className =
    "suspicious-process-item";

processCard.innerHTML = `
    <div>
        <strong>
            ${process.name ?? "Unknown Process"}
        </strong>

        <small>
            PID: ${process.pid ?? "N/A"}
        </small>

        <small>
            Threat Level:
            ${process.threat_level ?? "UNKNOWN"}
        </small>
    </div>

    <div>
        <small>
            CPU:
            ${process.cpu_usage ?? 0}%
        </small>

        <small>
            Memory:
            ${process.memory_usage ?? 0}%
        </small>

        <small>
            Threat Score:
            ${process.threat_score ?? 0}
        </small>
    </div>
`;
    
processCard.style.cursor = "pointer";

processCard.addEventListener("click", function() {
    alert(
        "Process Investigation\n\n" +
        "Name: " + (process.name ?? "Unknown") + "\n" +
        "PID: " + (process.pid ?? "N/A") + "\n" +
        "Threat Level: " + (process.threat_level ?? "UNKNOWN") + "\n" +
        "CPU: " + (process.cpu_usage ?? 0) + "%\n" +
        "Memory: " + (process.memory_usage ?? 0) + "%\n" +
        "Threat Score: " + (process.threat_score ?? 0)
    );
});

suspiciousProcessList.appendChild(processCard);

                }
            );

        }
        else {

            suspiciousProcessList.innerHTML = `
                <div class="no-threats">
                    <i class="fa-solid fa-circle-check"></i>
                    No suspicious processes detected.
                </div>
            `;

        }

        console.log(
            "Process monitoring data loaded:",
            data
        );

    }
    catch (error) {

        console.error(
            "Process monitoring error:",
            error
        );

        processMessage.textContent =
            "Unable to load process monitoring data.";

        processSecurityStatus.textContent =
            "ERROR";

        processStatusBadge.textContent =
            "ERROR";

        processStatusBadge.className =
            "status-badge danger";

    }

}

// ==========================================
// LOAD ALL RUNNING PROCESSES
// ==========================================

async function loadAllProcesses() {

    const processList =
        document.getElementById("allProcessesList");

    const searchInput =
        document.getElementById("processSearchInput");

    if (!processList) return;

    processList.textContent = "Loading processes...";

    try {

        const response = await fetch(
            `${API_URL}/api/processes`
        );

        if (!response.ok) {
            throw new Error("Failed to load processes.");
        }

        const data = await response.json();

        const processes = data.processes || [];

        processList.innerHTML = "";

        processes.forEach(function(process) {

            const card = document.createElement("div");

            card.className = "suspicious-process-item";
            card.style.cursor = "pointer";

            card.innerHTML = `
                <strong>${process.name || "Unknown Process"}</strong>
                <small>PID: ${process.pid ?? "N/A"}</small>
                <small>CPU: ${process.cpu_usage ?? 0}%</small>
                <small>Memory: ${process.memory_usage ?? 0}%</small>
            `;

            card.addEventListener("click", function() {

                alert(
                    "Process Details\n\n" +
                    "Name: " + (process.name || "Unknown") + "\n" +
                    "PID: " + (process.pid ?? "N/A") + "\n" +
                    "Parent PID: " + (process.parent_pid ?? "N/A") + "\n" +
                    "Username: " + (process.username || "Unknown") + "\n" +
                    "Path: " + (process.executable_path || "Unavailable") + "\n" +
                    "Command: " + (process.command_line || "Unavailable") + "\n" +
                    "CPU: " + (process.cpu_usage ?? 0) + "%\n" +
                    "Memory: " + (process.memory_usage ?? 0) + "%"
                );

            });

            processList.appendChild(card);

        });

        if (searchInput) {
            searchInput.oninput = function() {

                const search =
                    searchInput.value.toLowerCase();

                Array.from(processList.children).forEach(
                    function(card) {

                        card.style.display =
                            card.textContent.toLowerCase().includes(search)
                                ? "block"
                                : "none";

                    }
                );

            };
        }

    }
    catch (error) {

        console.error("All processes error:", error);

        processList.textContent =
            "Unable to load processes. Check Flask server.";

    }
}

// ==========================================
// QUARANTINE HISTORY
// ==========================================

async function loadQuarantineHistory() {

    const quarantineSection =
        document.getElementById("quarantineSection");

    if (!quarantineSection) {
        console.error("Quarantine section not found.");
        return;
    }

    // Find the content area inside quarantine section
    const content =
        quarantineSection.querySelector(
            "#quarantineTable"
        ) ||
        quarantineSection;

    content.innerHTML = `
        <p>Loading quarantine history...</p>
    `;

    try {

        const response = await fetch(
            `${API_URL}/api/quarantine-history`
        );

        if (!response.ok) {
            throw new Error(
                `Server returned ${response.status}`
            );
        }

        const history =
            await response.json();

        console.log(
            "Quarantine history:",
            history
        );

        // ----------------------------------
        // NO QUARANTINED FILES
        // ----------------------------------

        if (!history || history.length === 0) {

            content.innerHTML = `
                <div class="no-threats">
                    <i class="fa-solid fa-circle-check"></i>
                    <p>No quarantined files found.</p>
                </div>
            `;i

            
            return;
        }

        // ----------------------------------
        // CREATE TABLE
        // ----------------------------------

        let html = `

            <div class="quarantine-table-wrapper">

                <table class="history-table">

                    <thead>

                        <tr>
                            <th>File Name</th>
                            <th>Original Path</th>
                            <th>Quarantine Time</th>
                            <th>Threat Level</th>
                        </tr>

                    </thead>

                    <tbody>
        `;

        history.forEach(function(file, index) {

            html += `

                <tr>

                    <td>
                        ${file.quarantined_name ||
                            file.file_name ||
                            file.filename ||
                            "Unknown"}
                    </td>

                    <td>
                        ${file.original_path ||
                          "N/A"}
                    </td>

                    <td>
                        ${file.quarantine_time || "N/A"}
                    </td>

                    <td>

                        <span class="status-badge safe">
                            ${file.threat_level || "UNKNOWN"}
                        </span>

                    </td>
                    <td>
                        <button
                            type="button"
                            class="restore-quarantine-button"
                            data-restore-index="${index}">
                            Restore
                        </button>
                    </td>

                </tr>

            `;

        });

        html += `

                    </tbody>

                </table>

            </div>

        `;

        content.innerHTML = html;

        content.querySelectorAll(".restore-quarantine-button").forEach(function(button) {

    button.addEventListener("click", function() {

        const index = Number(button.dataset.restoreIndex);

        const file = history[index];

        if (file) {
            restoreQuarantinedFile(
                file.original_path,
                file.quarantined_name
            );
        }

    });

});

    }
    catch (error) {

        console.error(
            "Quarantine History Error:",
            error
        );

        content.innerHTML = `
            <div class="no-threats">
                <p>
                    Unable to load quarantine history.
                </p>

                <small>
                    ${error.message}
                </small>
            </div>
        `;

    }

}

async function restoreQuarantinedFile(originalPath, quarantinedName) {

    const confirmation = confirm(
        "Restore this file to its original location? Do not open or run it."
    );

    if (!confirmation) {
        return;
    }

    try {

        const response = await fetch(`${API_URL}/api/restore-file`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                original_path: originalPath,
                quarantined_name: quarantinedName
            })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Restore failed.");
        }

        alert(
            "File restored. Do not open or run it until it has been checked."
        );

        await loadQuarantineHistory();

    } catch (error) {

        console.error("Restore error:", error);

        alert("Restore failed: " + error.message);

    }
}

// ==========================================
// USB DRIVE DETECTION
// ==========================================

async function loadUsbDrives() {

    const driveSelect =
        document.getElementById("usbDriveSelect");

    const status =
        document.getElementById("usbScanStatus");

    if (!driveSelect) {
        return;
    }

    try {

        const response =
            await fetch(`${API_URL}/api/usb-drives`);

        const data = await response.json();

        driveSelect.innerHTML = "";

        if (!data.success || data.drives.length === 0) {

            driveSelect.innerHTML =
                '<option value="">No USB drive detected</option>';

            status.textContent =
                "Connect a USB drive and refresh.";

            return;
        }

        data.drives.forEach(function(drive) {

            const option =
                document.createElement("option");

            option.value = drive.drive;

            option.textContent =
                drive.drive + " (" + drive.filesystem + ")";

            driveSelect.appendChild(option);

        });

        status.textContent =
            data.total + " USB drive(s) detected.";

    }

    catch(error) {

        console.error("USB drive detection error:", error);

        status.textContent =
            "Unable to detect USB drives.";

    }

}


// Load drives when page opens
document.addEventListener("DOMContentLoaded", function() {

    loadUsbDrives();

    const refreshButton =
        document.getElementById("refreshUsbDrivesButton");

    if (refreshButton) {

        refreshButton.addEventListener("click", function() {

            loadUsbDrives();

        });

    }

});


// ==========================================
// USB SCAN BUTTON
// ==========================================

document.addEventListener("DOMContentLoaded", function() {

    const scanButton = document.getElementById("scanUsbButton");
    const driveSelect = document.getElementById("usbDriveSelect");
    const status = document.getElementById("usbScanStatus");
    const results = document.getElementById("usbScanResults");

    if (!scanButton) return;

    scanButton.addEventListener("click", async function() {

        const drive = driveSelect.value;

        if (!drive) {
            status.textContent = "Please select a USB drive.";
            return;
        }

        scanButton.disabled = true;
        status.textContent = "Scanning USB drive. Large drives may take time...";
        results.textContent = "Please wait...";

        try {

            const response = await fetch(
                `${API_URL}/api/usb-scan?drive=${encodeURIComponent(drive)}`
            );

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.error || "USB scan failed.");
            }

            const inventory = Array.isArray(data.inventory)
                ? data.inventory
                : [];

            status.textContent =
                `Scan completed | Files: ${data.scanned_files}` +
                ` | Folders: ${data.scanned_folders}` +
                ` | Clean: ${data.clean_count}` +
                ` | Review: ${data.review_count}` +
                ` | Detected: ${data.detected_count}` +
                ` | Unreadable: ${data.unreadable_count}`;

            results.innerHTML = "";

            // Summary
            const summary = document.createElement("div");
            summary.style.marginBottom = "15px";
            summary.textContent =
                `Total items: ${data.total_items} | ` +
                `Scan errors: ${(data.scan_errors || []).length}`;

            results.appendChild(summary);

            if (inventory.length === 0) {
                const empty = document.createElement("p");
                empty.textContent = "No files or folders found.";
                results.appendChild(empty);
                return;
            }

            // Inventory table
            const table = document.createElement("table");
            table.style.width = "100%";
            table.style.borderCollapse = "collapse";

            const headers = [
                "Name",
                "Type",
                "Size",
                "Status",
                "SHA-256",
                "Details"
            ];

            const thead = document.createElement("thead");
            const headerRow = document.createElement("tr");

            headers.forEach(function(header) {
                const th = document.createElement("th");
                th.textContent = header;
                th.style.padding = "10px";
                th.style.textAlign = "left";
                th.style.borderBottom = "1px solid #888";
                headerRow.appendChild(th);
            });

            thead.appendChild(headerRow);
            table.appendChild(thead);

            const tbody = document.createElement("tbody");

            inventory.forEach(function(item) {

                const row = document.createElement("tr");

                const values = [
                    item.file_name || "Unknown",
                    item.item_type === "FOLDER"
                        ? "Folder"
                        : (item.extension || "File"),
                    item.item_type === "FOLDER"
                        ? "—"
                        : formatUsbSize(item.size_bytes),
                    item.status || "UNKNOWN",
                    item.sha256 || "—",
                    Array.isArray(item.reasons)
                        ? item.reasons.join("; ") || "No issues detected by configured checks"
                        : "—"
                ];

                values.forEach(function(value, index) {

                    const cell = document.createElement("td");
                    cell.textContent = value;
                    cell.style.padding = "10px";
                    cell.style.borderBottom = "1px solid #ddd";
                    cell.style.verticalAlign = "top";

                    if (index === 3) {
                        cell.style.fontWeight = "bold";

                        if (value === "CLEAN") {
                            cell.style.color = "green";
                        } else if (value === "REVIEW" || value === "UNREADABLE") {
                            cell.style.color = "orange";
                        } else if (value === "DETECTED") {
                            cell.style.color = "red";
                        }
                    }

                    if (index === 4) {
                        cell.style.fontSize = "11px";
                        cell.style.wordBreak = "break-all";
                    }

                    if (index === 5) {
                        cell.style.minWidth = "200px";
                    }

                    row.appendChild(cell);
                });

                tbody.appendChild(row);
            });

            table.appendChild(tbody);

            const tableWrapper = document.createElement("div");
            tableWrapper.style.width = "100%";
            tableWrapper.style.overflowX = "auto";
            tableWrapper.appendChild(table);

            results.appendChild(tableWrapper);

            // Scan errors
            if (Array.isArray(data.scan_errors) && data.scan_errors.length > 0) {

                const errorHeading = document.createElement("h4");
                errorHeading.textContent = "Files or folders that could not be accessed";
                results.appendChild(errorHeading);

                data.scan_errors.forEach(function(error) {
                    const errorItem = document.createElement("p");
                    errorItem.textContent =
                        `${error.path}: ${error.message}`;
                    results.appendChild(errorItem);
                });
            }

            const note = document.createElement("p");
            note.style.marginTop = "12px";
            note.textContent =
                "CLEAN means no configured detection rule was triggered. " +
                "It does not guarantee that a file is malware-free.";

            results.appendChild(note);

        }

        catch(error) {

            console.error("USB scan error:", error);
            status.textContent = "USB scan failed.";
            results.textContent = error.message;

        }

        finally {
            scanButton.disabled = false;
        }

    });

});

// Convert bytes into readable sizes
function formatUsbSize(bytes) {

    if (bytes === null || bytes === undefined || isNaN(bytes)) {
        return "—";
    }

    if (bytes === 0) return "0 Bytes";

    const units = ["Bytes", "KB", "MB", "GB", "TB"];
    const index = Math.floor(Math.log(bytes) / Math.log(1024));

    const size = bytes / Math.pow(1024, index);

    return size.toFixed(2) + " " + units[index];
}
