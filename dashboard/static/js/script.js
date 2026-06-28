document.addEventListener('DOMContentLoaded', () => {
    // Polling interval (2 seconds)
    const POLL_INTERVAL = 2000;

    // DOM Elements
    const totalEventsEl = document.getElementById('val-total-events');
    const totalAttacksEl = document.getElementById('val-total-attacks');
    const totalBlockedEl = document.getElementById('val-total-blocked');
    const eventsBodyEl = document.getElementById('events-body');
    const blockedListEl = document.getElementById('blocked-list');

    // Function to animate number changes
    function animateValue(obj, start, end, duration) {
        if (start === end) return;
        let startTimestamp = null;
        const step = (timestamp) => {
            if (!startTimestamp) startTimestamp = timestamp;
            const progress = Math.min((timestamp - startTimestamp) / duration, 1);
            obj.innerHTML = Math.floor(progress * (end - start) + start);
            if (progress < 1) {
                window.requestAnimationFrame(step);
            }
        };
        window.requestAnimationFrame(step);
    }

    // Function to format date
    function formatTime(dateString) {
        const d = new Date(dateString);
        return d.toLocaleTimeString([], { hour12: false }) + '.' + d.getMilliseconds();
    }

    // Main fetch function
    async function fetchData() {
        try {
            const response = await fetch('/api/status');
            const result = await response.json();

            if (result.status === 'success') {
                const data = result.data;
                
                // Update Metrics with animation
                animateValue(totalEventsEl, parseInt(totalEventsEl.innerText) || 0, data.total_events, 500);
                animateValue(totalAttacksEl, parseInt(totalAttacksEl.innerText) || 0, data.total_attacks, 500);
                animateValue(totalBlockedEl, parseInt(totalBlockedEl.innerText) || 0, data.total_blocked, 500);

                // Update Events Table
                eventsBodyEl.innerHTML = '';
                data.recent_events.forEach(event => {
                    const row = document.createElement('tr');
                    
                    const badgeClass = event.prediction === 'DDoS' ? 'badge-ddos' : 'badge-benign';
                    
                    row.innerHTML = `
                        <td style="font-family: monospace; color: #9ca3af;">${event.timestamp}</td>
                        <td style="font-weight: 600;">${event.src_ip}</td>
                        <td style="color: #9ca3af;">${event.dst_ip}</td>
                        <td><span class="badge ${badgeClass}">${event.prediction}</span></td>
                    `;
                    eventsBodyEl.appendChild(row);
                });

                // Update Blocked List
                blockedListEl.innerHTML = '';
                if(data.recent_blocked.length === 0) {
                    blockedListEl.innerHTML = '<li style="color: #9ca3af; justify-content: center;">No IPs currently blocked</li>';
                } else {
                    data.recent_blocked.forEach(ip => {
                        const li = document.createElement('li');
                        li.innerHTML = `
                            <span class="ip-address">${ip.ip}</span>
                            <span class="block-time">${ip.block_time}</span>
                        `;
                        blockedListEl.appendChild(li);
                    });
                }
            }
        } catch (error) {
            console.error("Error fetching dashboard data:", error);
        }
    }

    // Initial fetch
    fetchData();

    // Set polling
    setInterval(fetchData, POLL_INTERVAL);
});
