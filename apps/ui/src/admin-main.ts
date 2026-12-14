import './style.css';
import './admin.css';
import { mountMcpAdmin } from './admin-view.ts';

const root = document.querySelector('#app');
if (root) mountMcpAdmin(root);
