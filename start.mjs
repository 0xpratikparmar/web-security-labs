import {makeServer} from './server.mjs';
makeServer().listen(8787,'127.0.0.1',()=>console.log('ScopeGuard: http://127.0.0.1:8787'));
