/* Contact form -> mailto handoff. Externalized from contact.html for CSP
 * (script-src 'self'). No server-side templating inside this file. */
(function () {
  var form = document.getElementById('contactForm');
  if (!form) return;
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var name = document.getElementById('name').value;
    var company = document.getElementById('company').value;
    var email = document.getElementById('email').value;
    var usecase = document.getElementById('usecase').value;
    var message = document.getElementById('message').value;
    var body = "Name: " + name + "\nCompany: " + company + "\nEmail: " + email +
               "\nUse case: " + usecase + "\n\n" + message;
    var mailto = "mailto:rrveloz2019@gmail.com?subject=" +
                 encodeURIComponent("QRL inquiry from " + name) +
                 "&body=" + encodeURIComponent(body);
    document.getElementById('formStatus').textContent = "Opening your email client to send this message...";
    window.location.href = mailto;
  });
})();
