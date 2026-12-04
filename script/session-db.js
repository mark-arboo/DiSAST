class SessionIndexedDB {
  constructor(dbName = 'SessionFallbackDB', storeName = 'tab_sessions') {
    this.dbName = dbName;
    this.storeName = storeName;
    this.tabId = this._getOrCreateTabId();
    this.dbPromise = this._initDB();
    this._holdTabLock();
  }

  // Il lock resta acquisito finche' la scheda e' viva (si rilascia con refresh o chiusura)
  _holdTabLock() {
    if (navigator.locks) {
      navigator.locks.request(`disast-tab-${this.tabId}`, () => new Promise(() => {}));
    }
  }

  // Elimina i dati delle schede chiuse: il loro lock risulta libero
  async clearOrphanTabs() {
    if (!navigator.locks) return;
    const db = await this.dbPromise;
    const keys = await new Promise((resolve, reject) => {
      const req = db.transaction(this.storeName, 'readonly').objectStore(this.storeName).getAllKeys();
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });

    const tabIds = new Set(keys.map(k => String(k).split(':')[0]));
    tabIds.delete(this.tabId);
    for (const tabId of tabIds) {
      await navigator.locks.request(`disast-tab-${tabId}`, { ifAvailable: true }, async (lock) => {
        if (!lock) return;
        await new Promise((resolve, reject) => {
          const tx = db.transaction(this.storeName, 'readwrite');
          const store = tx.objectStore(this.storeName);
          keys.filter(k => String(k).startsWith(`${tabId}:`)).forEach(k => store.delete(k));
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      });
    }
  }

  // Genera o recupera un ID univoco per la scheda corrente
  _getOrCreateTabId() {
    let id = sessionStorage.getItem('__idb_tab_id');
    if (!id) {
      id = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}_${Math.random()}`;
      sessionStorage.setItem('__idb_tab_id', id);
    }
    return id;
  }

  _initDB() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(this.dbName, 1);

      request.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  // Crea una chiave composta: "ID_SCHEDA:nome_chiave"
  _scopedKey(key) {
    return `${this.tabId}:${key}`;
  }

  // Equivalente di sessionStorage.setItem()
  async setItem(key, value) {
    const db = await this.dbPromise;
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      tx.objectStore(this.storeName).put(value, this._scopedKey(key));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // Equivalente di sessionStorage.getItem()
  async getItem(key) {
    const db = await this.dbPromise;
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readonly');
      const req = tx.objectStore(this.storeName).get(this._scopedKey(key));
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
    });
  }

  // Equivalente di sessionStorage.removeItem()
  async removeItem(key) {
    const db = await this.dbPromise;
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      tx.objectStore(this.storeName).delete(this._scopedKey(key));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // Cancella tutti i dati della scheda corrente
  async clearCurrentTab() {
    const db = await this.dbPromise;
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      const store = tx.objectStore(this.storeName);
      const req = store.openCursor();

      req.onsuccess = (e) => {
        const cursor = e.target.result;
        if (cursor) {
          if (String(cursor.key).startsWith(`${this.tabId}:`)) {
            cursor.delete();
          }
          cursor.continue();
        }
      };

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
}
