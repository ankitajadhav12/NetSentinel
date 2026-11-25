async function triggerSimulation(scenario, csrfToken) {
  const res = await fetch('/api/monitoring/simulate', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRFToken': csrfToken,
    },
    body: JSON.stringify({ scenario }),
  });
  if (res.ok) {
    window.location.reload();
  }
}
