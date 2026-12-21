// better-sqlite3-multiple-ciphers is API-compatible with better-sqlite3 (adds cipher PRAGMAs).
declare module 'better-sqlite3-multiple-ciphers' {
  import Database = require('better-sqlite3');
  export = Database;
}
