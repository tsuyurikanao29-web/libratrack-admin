// Shows or hides a password field when its eye button is clicked.
// This only changes how the password is displayed. It does not change the login.
document.querySelectorAll('.toggle-password').forEach(function (button) {
  button.addEventListener('click', function () {
    var input = document.getElementById(button.dataset.target);
    var showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    button.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    button.setAttribute('aria-pressed', showing ? 'false' : 'true');
  });
});
