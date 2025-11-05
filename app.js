let performanceChart = null;
let testResults = {};

// Initialize the application
document.addEventListener('DOMContentLoaded', () => {
    const runTestBtn = document.getElementById('runTestBtn');
    runTestBtn.addEventListener('click', runPerformanceTest);
});

// Generate test data based on plaintext only
function generateTestData() {
    const plaintext = document.getElementById('plaintext').value;
    return plaintext || "Hello World!";
}

// Generate random key
function generateKey(length) {
    return crypto.getRandomValues(new Uint8Array(length));
}

// Performance testing function
async function runPerformanceTest() {
    const runTestBtn = document.getElementById('runTestBtn');
    if (!runTestBtn) return;
    
    runTestBtn.disabled = true;
    runTestBtn.innerHTML = 'Running Tests... <span class="spinner"></span>';
    
    const iterations = parseInt(document.getElementById('iterations').value);
    
    // Validate iterations
    if (isNaN(iterations) || iterations < 1) {
        alert('Please enter a valid number of iterations (minimum 1)');
        runTestBtn.disabled = false;
        runTestBtn.innerHTML = 'Run Performance Test';
        return;
    }
    
    if (iterations > 10000) {
        if (!confirm('High iteration count may take a long time. Continue?')) {
            runTestBtn.disabled = false;
            runTestBtn.innerHTML = 'Run Performance Test';
            return;
        }
    }
    
    const testData = generateTestData();
    
    // Validate test data
    if (!testData || testData.length === 0) {
        alert('Please enter some plaintext to encrypt');
        runTestBtn.disabled = false;
        runTestBtn.innerHTML = 'Run Performance Test';
        return;
    }
    
    // Clear previous results
    testResults = {};
    
    try {
        // Test each algorithm with status updates
        runTestBtn.innerHTML = 'Testing AES... <span class="spinner"></span>';
        await testAES(testData, iterations);
        await new Promise(resolve => setTimeout(resolve, 10));
        
        runTestBtn.innerHTML = 'Testing SPECK... <span class="spinner"></span>';
        await testSPECK(testData, iterations);
        await new Promise(resolve => setTimeout(resolve, 10));
        
        runTestBtn.innerHTML = 'Testing PRESENT... <span class="spinner"></span>';
        await testPRESENT(testData, iterations);
        await new Promise(resolve => setTimeout(resolve, 10));
        
        runTestBtn.innerHTML = 'Testing ChaCha20... <span class="spinner"></span>';
        await testChaCha20(testData, iterations);
        await new Promise(resolve => setTimeout(resolve, 10));
        
        runTestBtn.innerHTML = 'Generating Results... <span class="spinner"></span>';
        
        // Display results
        displayResults();
        displayComparison();
        displayEvaluation();
        createChart();
        
        runTestBtn.innerHTML = 'Tests Complete - Run Again?';
    } catch (error) {
        console.error('Test error:', error);
        alert('Error running tests: ' + error.message);
        runTestBtn.innerHTML = 'Run Performance Test';
    }
    
    runTestBtn.disabled = false;
    runTestBtn.innerHTML = 'Run Performance Test';
}

// Test AES
async function testAES(data, iterations) {
    try {
        const cipher = new AESCipher();
        const key = generateKey(32); // 256 bits
        
        const startTime = performance.now();
        let totalSize = 0;
        
        for (let i = 0; i < iterations; i++) {
            const result = await cipher.encrypt(data, key);
            totalSize += result.ciphertext.length;
        }
        
        const endTime = performance.now();
        const duration = endTime - startTime;
        const avgTime = duration / iterations;
        const throughput = (totalSize / 1024 / 1024) / (duration / 1000);
    
        testResults['AES'] = {
            name: 'AES-256-GCM',
            avgTime: avgTime.toFixed(4),
            totalTime: duration.toFixed(2),
            throughput: throughput.toFixed(2),
            iterations: iterations,
            dataSize: (totalSize / 1024).toFixed(2),
            security: 'Very High (256-bit)',
            memoryUsage: 'Medium',
            color: '#3b82f6'
        };
    } catch (error) {
        console.error('AES test error:', error);
        throw new Error('AES encryption failed: ' + error.message);
    }
}

// Test SPECK
async function testSPECK(data, iterations) {
    try {
        const cipher = new SPECKCipher();
        const key = generateKey(16); // 128 bits
        
        const startTime = performance.now();
        let totalSize = 0;
        
        for (let i = 0; i < iterations; i++) {
            const result = cipher.encrypt(data, key);
            totalSize += result.length;
        }
        
        const endTime = performance.now();
        const duration = endTime - startTime;
        const avgTime = duration / iterations;
        const throughput = (totalSize / 1024 / 1024) / (duration / 1000);
        
        testResults['SPECK'] = {
            name: 'SPECK-128/128',
            avgTime: avgTime.toFixed(4),
            totalTime: duration.toFixed(2),
            throughput: throughput.toFixed(2),
            iterations: iterations,
            dataSize: (totalSize / 1024).toFixed(2),
            security: 'High (128-bit)',
            memoryUsage: 'Low',
            color: '#10b981'
        };
    } catch (error) {
        console.error('SPECK test error:', error);
        throw new Error('SPECK encryption failed: ' + error.message);
    }
}

// Test PRESENT
async function testPRESENT(data, iterations) {
    try {
        const cipher = new PRESENTCipher();
        const key = generateKey(10); // 80 bits
        
        const startTime = performance.now();
        let totalSize = 0;
        
        for (let i = 0; i < iterations; i++) {
            const result = cipher.encrypt(data, key);
            totalSize += result.length;
        }
        
        const endTime = performance.now();
        const duration = endTime - startTime;
        const avgTime = duration / iterations;
        const throughput = (totalSize / 1024 / 1024) / (duration / 1000);
        
        testResults['PRESENT'] = {
            name: 'PRESENT-80',
            avgTime: avgTime.toFixed(4),
            totalTime: duration.toFixed(2),
            throughput: throughput.toFixed(2),
            iterations: iterations,
            dataSize: (totalSize / 1024).toFixed(2),
            security: 'Medium (80-bit)',
            memoryUsage: 'Very Low',
            color: '#f59e0b'
        };
    } catch (error) {
        console.error('PRESENT test error:', error);
        throw new Error('PRESENT encryption failed: ' + error.message);
    }
}

// Test ChaCha20
async function testChaCha20(data, iterations) {
    try {
        const cipher = new ChaCha20Cipher();
        const key = generateKey(32); // 256 bits
        
        const startTime = performance.now();
        let totalSize = 0;
        
        for (let i = 0; i < iterations; i++) {
            const result = cipher.encrypt(data, key);
            totalSize += result.ciphertext.length;
        }
        
        const endTime = performance.now();
        const duration = endTime - startTime;
        const avgTime = duration / iterations;
        const throughput = (totalSize / 1024 / 1024) / (duration / 1000);
        
        testResults['ChaCha20'] = {
            name: 'ChaCha20',
            avgTime: avgTime.toFixed(4),
            totalTime: duration.toFixed(2),
            throughput: throughput.toFixed(2),
            iterations: iterations,
            dataSize: (totalSize / 1024).toFixed(2),
            security: 'Very High (256-bit)',
            memoryUsage: 'Low',
            color: '#8b5cf6'
        };
    } catch (error) {
        console.error('ChaCha20 test error:', error);
        throw new Error('ChaCha20 encryption failed: ' + error.message);
    }
}

// Display results
function displayResults() {
    const container = document.getElementById('resultsContainer');
    if (!container) {
        console.error('Results container not found');
        return;
    }
    
    container.innerHTML = '';
    
    Object.keys(testResults).forEach(algo => {
        const result = testResults[algo];
        const card = document.createElement('div');
        card.className = 'result-card';
        card.style.borderLeftColor = result.color;
        
        card.innerHTML = `
            <h3>${result.name}</h3>
            <div class="metric">
                <span class="metric-label">Average Time:</span>
                <span class="metric-value">${result.avgTime} ms</span>
            </div>
            <div class="metric">
                <span class="metric-label">Total Time:</span>
                <span class="metric-value">${result.totalTime} ms</span>
            </div>
            <div class="metric">
                <span class="metric-label">Throughput:</span>
                <span class="metric-value">${result.throughput} MB/s</span>
            </div>
            <div class="metric">
                <span class="metric-label">Iterations:</span>
                <span class="metric-value">${result.iterations}</span>
            </div>
        `;
        
        container.appendChild(card);
    });
}

// Display comparison table
function displayComparison() {
    const tbody = document.getElementById('comparisonBody');
    if (!tbody) {
        console.error('Comparison body not found');
        return;
    }
    
    tbody.innerHTML = '';
    
    Object.keys(testResults).forEach(algo => {
        const result = testResults[algo];
        const row = document.createElement('tr');
        
        row.innerHTML = `
            <td><strong>${result.name}</strong></td>
            <td>${result.avgTime} ms</td>
            <td>${result.throughput} MB/s</td>
            <td>${result.memoryUsage}</td>
            <td>${result.security}</td>
        `;
        
        tbody.appendChild(row);
    });
}

// Display evaluation
function displayEvaluation() {
    // Validate required elements
    const fastestElem = document.getElementById('fastest');
    const mostSecureElem = document.getElementById('mostSecure');
    const bestPerfElem = document.getElementById('bestPerformance');
    const mostEfficientElem = document.getElementById('mostEfficient');
    const recommendationsElem = document.getElementById('recommendations');
    
    if (!fastestElem || !mostSecureElem || !bestPerfElem || !mostEfficientElem || !recommendationsElem) {
        console.error('Evaluation elements not found');
        return;
    }
    
    // Find best in each category
    let fastest = null;
    let mostSecure = null;
    let mostEfficient = null;
    let bestOverall = null;
    
    let minTime = Infinity;
    let maxThroughput = 0;
    
    Object.keys(testResults).forEach(algo => {
        const result = testResults[algo];
        const time = parseFloat(result.avgTime);
        const throughput = parseFloat(result.throughput);
        
        if (time < minTime) {
            minTime = time;
            fastest = algo;
        }
        
        if (throughput > maxThroughput) {
            maxThroughput = throughput;
            bestOverall = algo;
        }
    });
    
    // Security evaluation
    mostSecure = 'AES or ChaCha20 (both 256-bit)';
    mostEfficient = 'PRESENT (Ultra-lightweight)';
    
    // Check if we have valid results
    if (!fastest || !bestOverall) {
        console.error('No valid results to evaluate');
        return;
    }
    
    fastestElem.innerHTML = `
        <strong>${fastest}</strong> - ${testResults[fastest].avgTime} ms average time
    `;
    
    mostSecureElem.innerHTML = `
        <strong>${mostSecure}</strong> - Highest security level
    `;
    
    bestPerfElem.innerHTML = `
        <strong>${bestOverall}</strong> - ${testResults[bestOverall].throughput} MB/s throughput
    `;
    
    mostEfficientElem.innerHTML = `
        <strong>${mostEfficient}</strong> - Minimal resource requirements
    `;
    
    // Generate recommendations
    recommendationsElem.innerHTML = `
        <h4>Recommendations</h4>
        <ul>
            <li><strong>For Web Applications & HTTPS:</strong> Use AES-256-GCM for maximum compatibility and hardware acceleration</li>
            <li><strong>For IoT & Embedded Systems:</strong> Use SPECK or PRESENT for resource-constrained devices</li>
            <li><strong>For Mobile Applications:</strong> Use ChaCha20 for excellent software performance without hardware requirements</li>
            <li><strong>For High-Security Applications:</strong> Use AES-256 or ChaCha20 for government/military-grade encryption</li>
            <li><strong>For RFID/Smart Cards:</strong> Use PRESENT for ultra-low power consumption</li>
            <li><strong>For Real-time Streaming:</strong> Use ChaCha20 for low latency and high throughput</li>
        </ul>
        
        <h4 style="margin-top: 20px;">Performance Summary</h4>
        <p><strong>Speed Winner:</strong> ${fastest} completed fastest with ${testResults[fastest].avgTime}ms average</p>
        <p><strong>Throughput Winner:</strong> ${bestOverall} achieved highest throughput at ${testResults[bestOverall].throughput} MB/s</p>
        <p><strong>Balance Winner:</strong> ChaCha20 offers the best balance of security, speed, and portability</p>
    `;
}

// Create performance chart (Simple HTML/CSS version)
function createChart() {
    const chartContainer = document.getElementById('chartContainer');
    if (!chartContainer) {
        console.error('Chart container not found');
        return;
    }
    
    chartContainer.style.display = 'block';
    
    const canvas = document.getElementById('performanceChart');
    if (canvas) {
        canvas.style.display = 'none';
    }
    
    const labels = Object.keys(testResults);
    if (labels.length === 0) {
        console.error('No test results available');
        return;
    }
    
    const avgTimes = labels.map(algo => parseFloat(testResults[algo].avgTime));
    const throughputs = labels.map(algo => parseFloat(testResults[algo].throughput));
    
    const maxTime = Math.max(...avgTimes);
    const maxThroughput = Math.max(...throughputs);
    
    let chartHTML = '<div style="margin-bottom: 30px;"><h3 style="text-align: center; margin-bottom: 20px;">Performance Visualization</h3>';
    
    // Time comparison bars
    chartHTML += '<div style="margin-bottom: 40px;"><h4 style="margin-bottom: 15px;">Average Encryption Time (lower is better)</h4>';
    labels.forEach((algo, index) => {
        const time = avgTimes[index];
        const percentage = (time / maxTime) * 100;
        const color = testResults[algo].color;
        
        chartHTML += `
            <div style="margin-bottom: 15px;">
                <div style="display: flex; justify-content: space-between; margin-bottom: 5px;">
                    <span style="font-weight: 600;">${algo}</span>
                    <span style="color: ${color}; font-weight: bold;">${time} ms</span>
                </div>
                <div style="background: #e2e8f0; border-radius: 10px; overflow: hidden; height: 30px;">
                    <div style="background: linear-gradient(90deg, ${color}, ${color}dd); width: ${percentage}%; height: 100%; display: flex; align-items: center; padding-left: 10px; color: white; font-weight: 600; transition: width 0.5s;">
                        ${percentage.toFixed(1)}%
                    </div>
                </div>
            </div>
        `;
    });
    chartHTML += '</div>';
    
    // Throughput comparison bars
    chartHTML += '<div><h4 style="margin-bottom: 15px;">Throughput (higher is better)</h4>';
    labels.forEach((algo, index) => {
        const throughput = throughputs[index];
        const percentage = (throughput / maxThroughput) * 100;
        const color = testResults[algo].color;
        
        chartHTML += `
            <div style="margin-bottom: 15px;">
                <div style="display: flex; justify-content: space-between; margin-bottom: 5px;">
                    <span style="font-weight: 600;">${algo}</span>
                    <span style="color: ${color}; font-weight: bold;">${throughput} MB/s</span>
                </div>
                <div style="background: #e2e8f0; border-radius: 10px; overflow: hidden; height: 30px;">
                    <div style="background: linear-gradient(90deg, ${color}, ${color}dd); width: ${percentage}%; height: 100%; display: flex; align-items: center; padding-left: 10px; color: white; font-weight: 600; transition: width 0.5s;">
                        ${percentage.toFixed(1)}%
                    </div>
                </div>
            </div>
        `;
    });
    chartHTML += '</div></div>';
    
    chartContainer.innerHTML = chartHTML;
}
