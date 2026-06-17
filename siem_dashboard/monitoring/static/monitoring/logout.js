document.addEventListener('DOMContentLoaded', function() {
	const form = document.querySelector('.logout-card form');
	if (form) {
		form.addEventListener('submit', function() {
			// Optional: small UX touch to prevent double submissions
			const submitBtn = form.querySelector('button[type="submit"]');
			if (submitBtn) {
				submitBtn.disabled = true;
				submitBtn.textContent = 'Signing out...';
			}
		});
	}
});


