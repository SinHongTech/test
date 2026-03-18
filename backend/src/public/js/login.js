const body = document.body;

const goSignup  = document.getElementById('go-signup');
const goLogin2  = document.getElementById('go-login-2');
const navLogin  = document.getElementById('nav-login');
const navSignup = document.getElementById('nav-signup');

function showSignup() {
  body.classList.add('show-signup');
  navSignup.classList.add('active');
  navLogin.classList.remove('active');
}

function showLogin() {
  body.classList.remove('show-signup');
  navLogin.classList.add('active');
  navSignup.classList.remove('active');
}

goSignup?.addEventListener('click', showSignup);
goLogin2?.addEventListener('click', showLogin);

navSignup?.addEventListener('click', (e) => {
  e.preventDefault();
  showSignup();
});

navLogin?.addEventListener('click', (e) => {
  e.preventDefault();
  showLogin();
});