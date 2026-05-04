let arrayIssue = [];     // Array di tutte le segnalazioni caricate dei diversi files
let arrayFiles = [];     // Array dei files caricati in fase di creazione nuovo DB
let arrayHeader = ["File","ID Vulnerabilità","Titolo","Path","Severity","Stato","Release di rientro","GitLab","Branch/Tag","Fase","Note"];
let arrayState = ["Nuova","Pianificata","Falso positivo","Non in carico a NTT", "Risolta"];
let arrayFilterTitle = [];
let arrayFilterBranch = [];
let arrayFilterTitleSelected = [];
let arrayFilterBranchSelected = [];

let databaseName = "";
let checkedAll = false;

let filterTypeTitle="T";
let filterTypeBranch="B";

let excludeStatus = "Not An Issue"; // Stato della segnalazione da escludere dalla visualizzazione
let critical = 0;
let high = 0;
let medium = 0;
let low = 0;
let information = 0;

const requiredColumns = ["vulnID", "ruleDescription", "severity", "path", "classMethod", "line", "hash","status", "note"];

const columnMap = {
    "@VulnID": "vulnID",
    "Rule Description": "ruleDescription", 
    "Class.Method": "classMethod",
    "#Line": "line",
    "CWE ID": "cweID",
    "Severity": "severity",
    "SeverityLabel": "severityLabel",
    "Path": "path",
    "Hash": "hash",
    "Status": "status",
    "Note": "note",
    "Area": "area",
    "Componente": "componente",
    // ... altri mapping
};


function load() {
    
    if (localStorage.getItem('arrayIssue')) {
        arrayIssue = JSON.parse(localStorage.getItem('arrayIssue'));
    }

    if (localStorage.getItem('critical')) {
        critical = parseInt(localStorage.getItem('critical'));
    }

    if (localStorage.getItem('high')) {     
        high = parseInt(localStorage.getItem('high'));
    }

    if (localStorage.getItem('medium')) {
        medium = parseInt(localStorage.getItem('medium'));
    }   

    if (localStorage.getItem('low')) {      
        low = parseInt(localStorage.getItem('low'));
    }

    if (localStorage.getItem('information')) {
        information = parseInt(localStorage.getItem('information'));
    }

    setCruscotto();

    if (localStorage.getItem('databaseName')) {
        databaseName = localStorage.getItem('databaseName');
        setDBName(databaseName);
    }

    // uncheck all issues
    arrayIssue.forEach(obj => {
        obj.checked = false;
    });
    checkedAll = false

    if (arrayIssue.length > 0) {
        setTableHeaderFilter(arrayIssue);
        renderTable(arrayIssue);
    }

}


function mergeExcel(file) {
    if (!file) return;

    const reader = new FileReader();
    reader.onload = function(e) {
        const data = new Uint8Array(e.target.result);
        const workbook = XLSX.read(data, { type: 'array' });
        // Legge la prima pagina
        const firstSheetName = workbook.SheetNames[0];
        const worksheet = workbook.Sheets[firstSheetName];
        
        // Converte in JSON
        const arrayIssueTemp = XLSX.utils.sheet_to_json(worksheet, { defval: "", header: 0 });
        // Rimappa le proprietà
        arrayIssueTemp.forEach(row => {
            Object.keys(columnMap).forEach(oldKey => {
                if (row.hasOwnProperty(oldKey)) {
                    row[columnMap[oldKey]] = row[oldKey];
                    delete row[oldKey];
                }
            });
        });

        // verifica che ci siano le colonne obbligatorie
        const missingColumns = requiredColumns.filter(col => !arrayIssueTemp[0].hasOwnProperty(col));
        if (missingColumns.length > 0) {
            showAlert("Il file " + file.name + " non e' nel formato corretto");
            return;
        }

        // Effettua il merge con arrayIssue tramite il campo ID (generato con la funzione generateID) e aggiornando i campi Note, stato, release, gitlab, branch, fase
        // L'elenco delle segnalazioni modificate tramite ID deve essere inserito in un arrayId
        const arrayId = [];
        for (let i = 0; i < arrayIssueTemp.length; i++) {
            
            // Prende solo le issue confirmed
            if (arrayIssueTemp[i].status == excludeStatus) {
                arrayIssueTemp.splice(i, 1);
                i--;
                continue;
            };
            // trova l'elemento in arrayIssue che ha lo stesso ID
            const index = arrayIssue.findIndex(obj => obj["ID"] === generateID(arrayIssueTemp[i]));

            if (index !== -1) {
                // Se trovato, unisci i campi: Note, stato, release, gitlab, branch, fase 
                arrayIssue[index].note = arrayIssueTemp[i].note + ". Merged by ID from file: " + file.name;
                if (arrayIssueTemp[i].hasOwnProperty("release")) arrayIssue[index].release = arrayIssueTemp[i].release;
                if (arrayIssueTemp[i].hasOwnProperty("gitlab")) arrayIssue[index].gitlab = arrayIssueTemp[i].gitlab;
                if (arrayIssueTemp[i].hasOwnProperty("branch")) arrayIssue[index].branch = arrayIssueTemp[i].branch;
                if (arrayIssueTemp[i].hasOwnProperty("fase")) arrayIssue[index].fase = arrayIssueTemp[i].fase;
                
                arrayId.push(arrayIssueTemp[i].ID);

                // Verifica se lo stato è tra i valori consentiti
                if (arrayState.includes(arrayIssueTemp[i].stato)) {
                    arrayIssue[index].stato = arrayIssueTemp[i].stato;
                } else {
                    showAlert("Stato non valido per VulnID " + arrayIssueTemp[i].vulnID + ". Ripetere l'operazione di merge.");
                    return; 
                }
            } 
        }

        // Effettua il merge con arrayIssue tramite i campi: area, path, line, classMethod, ruleDescription e aggiornando i campi Note, stato, release, gitlab, branch, fase
        // esclude le issue che hanno l'ID contenuto in arrayId
        const target = 'src';
        for (let i = 0; i < arrayIssueTemp.length; i++) {
            // Prende solo le issue confirmed
            if (arrayIssueTemp[i].status == excludeStatus) {
                arrayIssueTemp.splice(i, 1);
                i--;
                continue;
            };
            
            // trova l'elemento in arrayIssue che ha i campi area, path, line, classMethod, ruleDescription uguali
            const index = arrayIssue.findIndex(obj => obj["area"].trim().toLowerCase() === arrayIssueTemp[i].area.trim().toLowerCase() &&
                                                        obj["path"].trim().toLowerCase().substring(obj["path"].trim().toLowerCase().indexOf(target), obj["path"].trim().toLowerCase().length) === arrayIssueTemp[i].path.trim().toLowerCase().substring(arrayIssueTemp[i].path.trim().toLowerCase().indexOf(target), arrayIssueTemp[i].path.trim().toLowerCase().length) &&            
                                                        obj["line"] === arrayIssueTemp[i].line &&
                                                        obj["classMethod"].trim().toLowerCase() === arrayIssueTemp[i].classMethod.trim().toLowerCase() &&
                                                        obj["ruleDescription"].trim().toLowerCase() === arrayIssueTemp[i].ruleDescription.trim().toLowerCase());
                                                        
            if (index !== -1) {

                // Esclude le issue che hanno l'ID contenuto in arrayId
                if (arrayId.includes(arrayIssue[index].ID)) continue;
                    
                // Se trovato, unisci i campi: Note, stato, release, gitlab, branch, fase 
                arrayIssue[index].note = arrayIssueTemp[i].note + ". Merged by fields area, path, line, classMethod, ruleDescription from file: " + file.name;
                if (arrayIssueTemp[i].hasOwnProperty("release")) arrayIssue[index].release = arrayIssueTemp[i].release;
                if (arrayIssueTemp[i].hasOwnProperty("gitlab")) arrayIssue[index].gitlab = arrayIssueTemp[i].gitlab;
                if (arrayIssueTemp[i].hasOwnProperty("branch")) arrayIssue[index].branch = arrayIssueTemp[i].branch;
                if (arrayIssueTemp[i].hasOwnProperty("fase")) arrayIssue[index].fase = arrayIssueTemp[i].fase;

                // Verifica se lo stato è tra i valori consentiti
                if (arrayState.includes(arrayIssueTemp[i].stato)) {
                    arrayIssue[index].stato = arrayIssueTemp[i].stato;
                } else {
                    showAlert("Stato non valido per VulnID " + arrayIssueTemp[i].vulnID + ". Ripetere l'operazione di merge.");
                    return; 
                }
            }   
        
        }
 
        // Render la tabella
        renderTable(arrayIssue);

        saveInLocalStorage();   

        showSuccess("File " + file.name + " caricato con successo.");
    };

    reader.readAsArrayBuffer(file);
}

function parseExcel(file) {
    if (!file) return;

    const reader = new FileReader();
    reader.onload = function(e) {
        const data = new Uint8Array(e.target.result);
        const workbook = XLSX.read(data, { type: 'array' });
        // Legge la prima pagina
        const firstSheetName = workbook.SheetNames[0];
        const worksheet = workbook.Sheets[firstSheetName];
        
        // Converte in JSON
        const arrayIssueTemp = XLSX.utils.sheet_to_json(worksheet, { defval: "", header: 0 });
        
        // Rimappa le proprietà
        arrayIssueTemp.forEach(row => {
            Object.keys(columnMap).forEach(oldKey => {
                if (row.hasOwnProperty(oldKey)) {
                    row[columnMap[oldKey]] = row[oldKey];
                    delete row[oldKey];
                }
            });
        });


        // verifica che ci siano le colonne obbligatorie
        const missingColumns = requiredColumns.filter(col => !arrayIssueTemp[0].hasOwnProperty(col));
        if (missingColumns.length > 0) {
            showAlert("Il file " + file.name + " non e' nel formato corretto");
            return;
        }

        // Aggiunge nuove segnalazioni   
        for (let i = 0; i < arrayIssueTemp.length; i++) {
            
            // Prende solo le issue confirmed
            if (arrayIssueTemp[i].status == excludeStatus) {
                arrayIssueTemp.splice(i, 1);
                i--;
                continue;
            };

            arrayIssueTemp[i].file = file.name;

            // Imposta il testo della severity
            if (arrayIssueTemp[i].severity == 1) {
               arrayIssueTemp[i].severityLabel = "Critical";
            } else if (arrayIssueTemp[i].severity == 2) {
               arrayIssueTemp[i].severityLabel = "High";
            } else if (arrayIssueTemp[i].severity == 3) {
               arrayIssueTemp[i].severityLabel = "Medium";
            } else if (arrayIssueTemp[i].severity == 4) {
               arrayIssueTemp[i].severityLabel = "Low";
            } else if (arrayIssueTemp[i].severity == 5) {
               arrayIssueTemp[i].severityLabel = "Information";
            }

            if (!arrayIssueTemp[i].hasOwnProperty("release")) arrayIssueTemp[i].release = "";
            if (!arrayIssueTemp[i].hasOwnProperty("branch")) arrayIssueTemp[i].branch = "";
            if (!arrayIssueTemp[i].hasOwnProperty("stato")) arrayIssueTemp[i].stato = "Nuova";
            if (!arrayIssueTemp[i].hasOwnProperty("ID")) arrayIssueTemp[i].ID = generateID(arrayIssueTemp[i]);
            if (!arrayIssueTemp[i].hasOwnProperty("gitlab")) arrayIssueTemp[i].gitlab = getGitLabValue(arrayIssueTemp[i].area, arrayIssueTemp[i].componente);
            if (!arrayIssueTemp[i].hasOwnProperty("fase")) arrayIssueTemp[i].fase = getFaseValue(arrayIssueTemp[i].componente);

            arrayIssueTemp[i].checked = false;
        }

        arrayIssue = arrayIssue.concat(arrayIssueTemp);

        // Conta le segnalazioni in base alla severity
        countIssue(arrayIssueTemp);

        saveInLocalStorage(); 


        // Render la tabella
        renderTable(arrayIssue);
    };

    reader.readAsArrayBuffer(file);

}

function renderTable(array) {

    showLoading();

    const container = document.getElementById('div-issue');
    container.innerHTML = "";
  /*  
    if (!array || array.length === 0) {
        container.innerHTML = '<p>Nessun dato da visualizzare.</p>';
        hideLoading();
        document.getElementById("total-reports").innerText = "0";
        return;
    }
*/
    let count = 0;
    let html = '<table class="issue-table">';
    html += '<thead>';
    html += '<tr>';
    html += `<th><input type="checkbox" id="ALL" name="ALL" value="true" onclick="checkAllIssues(this.checked)" ${checkedAll === true ? "checked" : ""}></th>`;
    for (let i=0; i<arrayHeader.length; i++) {
        if (arrayHeader[i] === "Titolo") {
             html += `<th>${arrayHeader[i]}<i class="fa fa-filter header-filter" aria-hidden="true" onclick="showFilterModal(arrayFilterTitle,'${filterTypeTitle}')"></i></th>`;
        } else if (arrayHeader[i] === "Branch/Tag") {
            html += `<th>${arrayHeader[i]}<i class="fa fa-filter header-filter" aria-hidden="true" onclick="showFilterModal(arrayFilterBranch,'${filterTypeBranch}')"></i></th>`;
        } else {
            html += `<th>${arrayHeader[i]}</th>`;
        }
    }
    html += '</tr>';
    html += '</thead>';
    html += '<tbody>';
    // tbody
    array.forEach(obj => {

        count++;
        let htmlTemp = `<tr ondblclick="showDetailModal('${generateID(obj)}')">`;

        htmlTemp += `<td><input type="checkbox" onclick="checkIssueById('${generateID(obj)}', this.checked)" id="${generateID(obj)}" name="${generateID(obj)}" value="true" ${obj.checked === true ? "checked" : ""}></td>`;
        htmlTemp += `<td title="${obj.file}">${obj.file}</td>`;
        htmlTemp += `<td title="${obj.vulnID}">${obj.vulnID}</td>`;
        let title = `${obj.ruleDescription.length > 50 ? obj.ruleDescription.substring(0, 47).replace(/</g, "&lt;").replace(/>/g, "&gt;")+"..." : obj.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")}`;
        htmlTemp += `<td title="${obj.ruleDescription}"><a target="_blank" class="cwe" href='https://cwe.mitre.org/data/definitions/${obj.cweID}.html'>${title} </a></td>`;
        htmlTemp += `<td title="${obj.path}">${obj.path.length > 80 ? obj.path.substring(0, 77)+"..." : obj.path}</td>`;

        if (obj.severity == 1) {
            //htmlTemp += `<td style="color: #f44336;font-weight: bold">${obj.severityLabel}</td>`;
            htmlTemp += `<td style="font-size: 16px;color: #f44336;font-weight: bold"><i class="fa fa-bug" aria-hidden="true" title="${obj.severityLabel}"></i></td>`;
        } else if (obj.severity == 2) {
            //htmlTemp += `<td style="color: #ff9800;font-weight: bold">${obj.severityLabel}</td>`;
            htmlTemp += `<td style="font-size: 16px;color: #ff9800;font-weight: bold"><i class="fa fa-bug" aria-hidden="true" title="${obj.severityLabel}"></i></td>`;
        } else if (obj.severity == 3) {
            //htmlTemp += `<td style="color: #fccf05;font-weight: bold">${obj.severityLabel}</td>`;
            htmlTemp += `<td style="font-size: 16px;color: #fccf05;font-weight: bold"><i class="fa fa-bug" aria-hidden="true" title="${obj.severityLabel}"></i></td>`;
        } else if (obj.severity == 4) {
            //htmlTemp += `<td style="color: #36af1d;font-weight: bold">${obj.severityLabel}</td>`;
            htmlTemp += `<td style="font-size: 16px;color: #36af1d;font-weight: bold"><i class="fa fa-bug" aria-hidden="true" title="${obj.severityLabel}"></i></td>`;
        } else if (obj.severity == 5) {
            //htmlTemp += `<td style="color: #2196F3;font-weight: bold">${obj.severityLabel}</td>`;
            htmlTemp += `<td style="font-size: 16px;color: #2196F3;font-weight: bold"><i class="fa fa-bug" aria-hidden="true" title="${obj.severityLabel}"></i></td>`;
        }
        
        htmlTemp += `<td title="${obj.stato}">${obj.stato}</td>`;
        htmlTemp += `<td title="${obj.release}">${obj.release}</td>`;
        htmlTemp += `<td title="${obj.gitlab}">${obj.gitlab}</td>`;
        htmlTemp += `<td title="${obj.branch}">${obj.branch}</td>`;
        htmlTemp += `<td title="${(obj.hasOwnProperty("fase") ? obj.fase : "")}">${(obj.hasOwnProperty("fase") ? obj.fase : "")}</td>`;
        htmlTemp += `<td title="${obj.note}">${obj.note.length > 80 ? obj.note.substring(0, 77)+"..." : obj.note}</td>`;
  
        htmlTemp += '</tr>'
        html += htmlTemp;
    });   

    html += '</tbody></table>';
    container.innerHTML = html;

    document.getElementById("view-div").style.display = "block";
    document.getElementById("total-reports").innerText = count;

    hideLoading();
}


function countIssue(array) {
   
    // conta la severity
    for (let i = 0; i < array.length; i++) {
        const obj = array[i];
        if (obj.status == 'Not An Issue') continue;

        if (obj.severity == 1) {
            critical++;
        } else if (obj.severity == 2) {
            high++;
        } else if (obj.severity == 3) {
            medium++;
        } else if (obj.severity == 4) {
            low++;
        } else if (obj.severity == 5) {
            information++;
        }
    }
    
    saveInLocalStorage(); 

    // Visualizza il numero di severity nel cruscotto
    setCruscotto();
}

function setCruscotto() {
    document.getElementById("critical-count").innerText = critical;
    document.getElementById("high-count").innerText = high;
    document.getElementById("medium-count").innerText = medium;
    document.getElementById("low-count").innerText = low;
    document.getElementById("information-count").innerText = information;
    document.getElementById("total-count").innerText = critical + high + medium + low + information;
}

function resetCruscotto() {
    critical = 0;
    high = 0;
    medium = 0;
    low = 0;
    information = 0;

    saveInLocalStorage(); 
}

function fireSearchButton() {
    arrayFilterTitleSelected = [];
    arrayFilterBranchSelected = [];
    arrayFilterTitle = [];
    arrayFilterBranch = [];
    document.getElementById('advanced-search-panel').classList.add('hide');
    searchIssue(true);
}

function fireFilterButton() {
    const filterType = document.getElementById('filter-type').value;
    if (filterType === 'T') {
        arrayFilterTitleSelected = Array.from(document.querySelectorAll('.header-filter-checkbox:checked')).map(cb => cb.value.replace(/</g, "&lt;").replace(/>/g, "&gt;"));
    } else if (filterType === 'B') {
        arrayFilterBranchSelected = Array.from(document.querySelectorAll('.header-filter-checkbox:checked')).map(cb => cb.value);
    }
    document.getElementById('filter-panel').classList.add('hide');
    document.getElementById('filter-panel').classList.remove('filter-panel');
    searchIssue(true);
}

function setTableHeaderFilter(array) {
    // valorizza l'array arrayFilterTitle facendo una distinct sul campo Rule Description sul parametro array e ordinando i valori 
    arrayFilterTitle = [...new Set(array.map(item => item.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")))].sort();
    // valorizza l'array arrayFilterBranch facendo una distinct sul campo Branch/Tag sul parametro array
    arrayFilterBranch = [...new Set(array.map(item => item.branch))].sort();
}

function searchIssue(render) {

    let key = document.getElementById('search-input').value.toLowerCase();
    let wholeword = document.getElementById('whole_word').checked;

    arrayIssue.forEach(obj => {
        obj.checked = false;
    });
    checkedAll = false;

    let filtered = arrayIssue;

    // Ottiene i files selezionati
    const checkedFiles = Array.from(document.querySelectorAll('.files-filter:checked')).map(cb => cb.value);
    // Applica il filtro sui files
    if (checkedFiles.length > 0 && checkedFiles.length <= 5) {
        filtered = filtered.filter(issue =>
            checkedFiles.some(partialName =>
                issue.file.toLowerCase().startsWith(partialName.trim().toLowerCase())
                // oppure, se vuoi trovare anche all'interno:
                // issue.file.toLowerCase().includes(partialName.trim().toLowerCase())
            )
        );
    }

    // Ottieni gli stati selezionati
    const checkedStates = Array.from(document.querySelectorAll('.stato-filter:checked')).map(cb => cb.value);
    // Applica il filtro stati
    if (checkedStates.length > 0 && checkedStates.length <= 5) {
        filtered = filtered.filter(issue => checkedStates.includes(issue.stato));
    }

    // Ottieni le severità selezionate
    const checkedSeverities = Array.from(document.querySelectorAll('.severity-filter:checked')).map(cb => cb.value);
    // Applica il filtro severity
    if (checkedSeverities.length > 0 && checkedSeverities.length <= 3) {
        filtered = filtered.filter(issue => checkedSeverities.includes(issue.severityLabel));
    } 

    if (key == "") {
        if (render) {
            setTableHeaderFilter(filtered);

            // filtra sulla base dei filtri di header
            if (arrayFilterTitleSelected.length > 0) {
                filtered = filtered.filter(issue => arrayFilterTitleSelected.includes(issue.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")));
            }   
            if (arrayFilterBranchSelected.length > 0) {
                filtered = filtered.filter(issue => arrayFilterBranchSelected.includes(issue.branch));
            }

            renderTable(filtered);
            return;
        } else {
            // filtra sulla base dei filtri di header
            if (arrayFilterTitleSelected.length > 0) {
                filtered = filtered.filter(issue => arrayFilterTitleSelected.includes(issue.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")));
            }   
            if (arrayFilterBranchSelected.length > 0) {
                filtered = filtered.filter(issue => arrayFilterBranchSelected.includes(issue.branch));
            }

            return filtered;
        }
    } 

    let arrayfiltered = [];
    if (wholeword) {
        // Filtra solo le corrispondenze esatte
        arrayfiltered = filtered.filter(elemento => elemento.file.toLowerCase() === key ||
                                            elemento.path.toLowerCase() === key ||
                                            elemento.stato.toLowerCase() === key ||
                                            elemento.release.toLowerCase() === key ||
                                            elemento.classMethod.toLowerCase() === key ||
                                            elemento.ruleDescription.toLowerCase() === key ||
                                            (elemento.hasOwnProperty("note") && typeof elemento.note === 'string' && elemento.note.toLowerCase() === key) ||
                                            elemento.severityLabel.toLowerCase() === key ||
                                            (elemento.hasOwnProperty("fase") && typeof elemento.fase === 'string' && elemento.fase.toLowerCase() === key) ||
                                            elemento.vulnID.toLowerCase() === key
                                        );
    } else {
        key = key.trim();
        arrayfiltered = filtered.filter(elemento => elemento.file.toLowerCase().includes(key) ||
                                        elemento.path.toLowerCase().includes(key) ||
                                        elemento.stato.toLowerCase().includes(key) ||
                                        elemento.release.toLowerCase().includes(key) ||
                                        elemento.classMethod.toLowerCase().includes(key) ||
                                        elemento.ruleDescription.toLowerCase().includes(key) ||
                                        (elemento.hasOwnProperty("note") && typeof elemento.note === 'string' && elemento.note.toLowerCase().includes(key)) ||
                                        elemento.severityLabel.toLowerCase().includes(key) ||
                                        (elemento.hasOwnProperty("fase") && typeof elemento.fase === 'string' && elemento.fase.toLowerCase().includes(key)) ||
                                        elemento.vulnID.toLowerCase().includes(key)
                                    );
    }

    if (render) {
        setTableHeaderFilter(arrayfiltered);
        // filtra sulla base dei filtri di header
        if (arrayFilterTitleSelected.length > 0) {
            arrayfiltered = arrayfiltered.filter(issue => arrayFilterTitleSelected.includes(issue.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")));
        }   
        if (arrayFilterBranchSelected.length > 0) {
            arrayfiltered = arrayfiltered.filter(issue => arrayFilterBranchSelected.includes(issue.branch));
        }

        renderTable(arrayfiltered);
        return;
    } else {
        if (arrayFilterTitleSelected.length > 0) {
            arrayfiltered = arrayfiltered.filter(issue => arrayFilterTitleSelected.includes(issue.ruleDescription.replace(/</g, "&lt;").replace(/>/g, "&gt;")));
        }   
        if (arrayFilterBranchSelected.length > 0) {
            arrayfiltered = arrayfiltered.filter(issue => arrayFilterBranchSelected.includes(issue.branch));
        }

        return arrayfiltered;
    }
}

function fireNewDBButton() {

    if (arrayIssue.length > 0) {
        if (!confirm("C'è un archivio già aperto. Continuando verrà chiuso il precedente. Vuoi continuare? ")) {
            return;
        }
    }

    arrayIssue = [];
    arrayFiles = [];
    document.getElementById("div-issue").innerHTML = "";
    document.getElementById("total-reports").innerHTML = "0";

    resetCruscotto();  
    setCruscotto();

    databaseName = "";
    setDBName(databaseName);
    
    checkedAll = false; 
    saveInLocalStorage(); 

    document.getElementById("newdb-modal").classList.add("newdb-modal");
    document.getElementById("newdb-modal").classList.remove("hide");
    document.getElementById("namedb-input").value = "";
    document.getElementById("namedb-input").focus();   
    document.getElementById("search-input").value = "";
    
    // Reset severity filters
    const severityCheckboxes = document.querySelectorAll('.severity-filter');
    severityCheckboxes.forEach(checkbox => checkbox.checked = true);

    // Reset files filters
    const filesCheckboxes = document.querySelectorAll('.files-filter');
    filesCheckboxes.forEach(checkbox => checkbox.checked = true);

    document.getElementById("whole_word").checked = false;
}

function fireHideNewDBButton() {
    document.getElementById("newdb-modal").classList.remove("newdb-modal");
    document.getElementById("newdb-modal").classList.add("hide");
    document.getElementById("file-list").innerHTML = "";
    fileInput = null;
    arrayFiles = [];
}

function addFile() {

    const fileInput = document.getElementById('file-input');
    const file = fileInput.files[0];
    if (!file) return;

    // Verifica se il file e' gia' stato aggiunto
    if (arrayFiles.some(f => f.name === file.name)) {
        showWarn("Il file " + file.name + " e' gia' stato aggiunto.");
        return;
    }

    document.getElementById("file-list").innerHTML += `<li>${file.name}</li>`;
    arrayFiles.push(file);
}

function fireSaveDBButton() {
    const dbName = document.getElementById("namedb-input").value;
    if (!dbName) {
        showWarn("Inserire il nome dell'archivio.");
        document.getElementById("namedb-input").focus();
        return;
    }

    if (arrayFiles == null || arrayFiles.length == 0) {
        showWarn("Inserire almeno un file da importare.");
        return;
    }

    // Creazione del files.
    for (let i = 0; i < arrayFiles.length; i++) {
        parseExcel(arrayFiles[i]);
    }

    arrayFiles = [];
    databaseName = dbName;


    // Chiude il pannello
    fireHideNewDBButton();

    // Visualizza il nome del DB
    setDBName(databaseName);
    document.getElementById('file-input').value = ""; // Reset del file input

    showSuccess("Archivio " + databaseName + " creato con successo.");
}


function fireExportExcelButton() {
    // Esporta l'arrayIssue in excel delle issue selezionate
    const selectedIssues = arrayIssue.filter(issue => issue.checked)
                                 .map(issue => JSON.parse(JSON.stringify(issue))); // deep copy

    if (selectedIssues.length === 0) {
        showWarn("Nessuna segnalazione selezionata");
        return;
    }

    // Scorre l'array e rimuove le proprieta' non volute
    selectedIssues.forEach(issue => {
        delete issue.checked;
        delete issue.severityLabel;
        delete issue.ID;
    });


    // Mappa da campo interno a nome Excel
    const exportColumnMap = {
        "vulnID": "@VulnID",
        "ruleDescription": "Rule Description",
        "classMethod": "Class.Method",
        "line": "#Line",
        "cweID": "CWE ID",
        "severity": "Severity",
        "severityLabel": "SeverityLabel",
        "path": "Path",
        "hash": "Hash",
        "status": "Status",
        "note": "Note",
        "area": "Area",
        "componente": "Componente",
        // ... altri mapping
    };

    const remappedData = selectedIssues.map(issue => {
        const newIssue = {};
        Object.keys(issue).forEach(key => {
            const exportKey = exportColumnMap[key] || key;
            newIssue[exportKey] = issue[key];
        });
        return newIssue;
    });
    
    const worksheet = XLSX.utils.json_to_sheet(remappedData );
    const workbook = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(workbook, worksheet, "Issue");
    XLSX.writeFile(workbook, databaseName + ".xlsx");
}

function fireDownloadDBButton() {
    if (arrayIssue.length == 0 ) {
        showWarn("Nessun archivio da salvare.");
        return;        
    }
    const databaseJsonString = JSON.stringify(arrayIssue);
    const blob = new Blob([databaseJsonString], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = databaseName + ".sast";
    link.click();
    URL.revokeObjectURL(link.href);
}

function fireOpenDBButton() {
    if (arrayIssue.length > 0 ) {
        if (!confirm("C'è un archivio già aperto. Continuando verrà chiuso il precedente. Vuoi continuare? ")) {
            return;
        }
    }

    arrayIssue = [];
    arrayFiles = [];
    document.getElementById("div-issue").innerHTML = "";
    document.getElementById("total-reports").innerHTML = "0";

    resetCruscotto();  
    setCruscotto();
    databaseName = "";
    setDBName(databaseName);
    checkedAll = false
    saveInLocalStorage(); 

    document.getElementById('opendb-input').click();

}

function loadFileDB() {
    const fileInput = document.getElementById('opendb-input');
    const file = fileInput.files[0];
    if (!file) return;

    // Visualizza il nome del DB
    databaseName = file.name.split('.').slice(0, -1).join('.');
    setDBName(databaseName);

    const reader = new FileReader();
    reader.onload = function(event) {
        const contents = event.target.result;
        try {
            arrayIssue = JSON.parse(contents);
            
            // Conta le segnalazioni in base alla severity
            countIssue(arrayIssue);

            // Render la tabella
            renderTable(arrayIssue);

            saveInLocalStorage(); 
            showSuccess("Archivio " + file.name + " caricato con successo.");

        } catch (e) {
            showAlert("Errore nel caricamento dell'archivio");
            setDBName("");
        }
    };
    reader.readAsText(file);
    document.getElementById('opendb-input').value = ""; // Reset del file input 

}

function setDBName(name) {
    document.getElementById("current-db-name").innerText = name;
    saveInLocalStorage(); 
}


function fireEditButton() {
    // modifica la segnalazione selezionata 
    let arrayChecked = arrayIssue.filter(elemento => elemento.checked === true);
    if (arrayChecked.length == 0) {
        showWarn("Nessuna segnalazione selezionata");
        return;
    }

    if (arrayChecked.length > 1) {
       // Crea una string con l'elenco degli ID separati dal carattere pipe |
       let IDS = arrayChecked.map(item => generateID(item)).join("|");

       showMultiEditModal(IDS);
       return;
    }

    showDetailModal(generateID(arrayChecked[0]));
}




function fireDeleteButton() {

    let arrayChecked = arrayIssue.filter(elemento => elemento.checked === true);

    if (arrayChecked.length == 0) {
        showWarn("Nessuna segnalazione selezionata");
        return;
    }

    // conferma eliminazione
    if (!confirm("Sei sicuro di voler eliminare le " + arrayChecked.length + " segnalazioni selezionate?")) {
        return;
    }

    // Elimina le segnalazioni selezionate
    arrayChecked.forEach(checked => {
        const index = arrayIssue.findIndex(obj => obj["ID"] === generateID(checked));
        if (index !== -1) {
            arrayIssue.splice(index, 1);
        }
    });

    // reset cruscotto
    resetCruscotto();

    // Conta le segnalazioni in base alla severity
    countIssue(arrayIssue);

    arrayIssue.forEach(obj => {
        obj.checked = false;
    });
    checkedAll = false;

    // Render la tabella
    renderTable(arrayIssue);
    saveInLocalStorage(); 

    showSuccess("Segnalazioni eliminate con successo.");
}

function showMultiEditModal(IDS) {
    const detailPanel = document.getElementById("multiedit-panel");
    
    document.getElementById("multiedit-id").value = IDS;

    detailPanel.classList.remove("hide");
    detailPanel.classList.add("multiedit-panel");

    // resetta i valori dei campi
    document.getElementById("multiedit-stato").value = "";
    document.getElementById("multiedit-release").value = "";
    document.getElementById("multiedit-note").value = "";
    document.getElementById("multiedit-gitlab").value = "";
    document.getElementById("multiedit-branch").value = "";
    document.getElementById("multiedit-fase").value = "";
}

function showFilterModal(arrayFilter, type) {

    // Aggiunge alla lista filter-list i valori di arrayFilter come checkbox
    const filterList = document.getElementById("filter-list");
    filterList.innerHTML = "";  
    arrayFilter.forEach(value => {
        // Se value è compreso in arrayFilterTitleSelected o arrayFilterBranchSelected, la checkbox deve essere selezionata
        if (type === 'T' && arrayFilterTitleSelected.includes(value)) {
            filterList.innerHTML += `<li><label><input type="checkbox" class="header-filter-checkbox" value="${value}" checked> ${value}</label></li>`;
        } else if (type === 'T' && !arrayFilterTitleSelected.includes(value)) {
            filterList.innerHTML += `<li><label><input type="checkbox" class="header-filter-checkbox" value="${value}"> ${value}</label></li>`;
        }

        if (type === 'B' && arrayFilterBranchSelected.includes(value)) {
            filterList.innerHTML += `<li><label><input type="checkbox" class="header-filter-checkbox" value="${value}" checked> ${value}</label></li>`;
        } else if (type === 'B' && !arrayFilterBranchSelected.includes(value)) {
            filterList.innerHTML += `<li><label><input type="checkbox" class="header-filter-checkbox" value="${value}"> ${value}</label></li>`;
        }
    }); 
    
    const filterPanel = document.getElementById("filter-panel");
    filterPanel.classList.remove("hide");
    filterPanel.classList.add("filter-panel");
    document.getElementById("filter-type").value = type;
}

function showDetailModal(ID) {
    const detailPanel = document.getElementById("detail-panel");
    
    arrayIssue.forEach(obj => {
        if (obj["ID"] === ID) {
            document.getElementById("detail-vulnId").value = obj.vulnID;
            document.getElementById("detail-title").value = obj.ruleDescription;   
            document.getElementById("detail-stato").value = obj.stato ==null ? "" : obj.stato;
            document.getElementById("detail-release").value = obj.release == null ? "" : obj.release;
            document.getElementById("detail-note").value = obj.note;
            document.getElementById("detail-fase").value = obj.fase == null ? "" : obj.fase;
            document.getElementById("detail-path").value = obj.path;
            document.getElementById("detail-method").value = obj.classMethod;
            document.getElementById("detail-line").value = obj.line;
            document.getElementById("detail-id").value = obj.ID;
            document.getElementById("detail-gitlab").value = obj.gitlab == null ? "" : obj.gitlab;
            document.getElementById("detail-branch").value = obj.branch == null ? "" : obj.branch;
            document.getElementById("detail-component").value = obj.componente == null ? "" : obj.componente;
            return;
        }
    });
    
    detailPanel.classList.remove("hide");
    detailPanel.classList.add("detail-panel");

}

function fireHideFilterButton() {
    const filterPanel = document.getElementById("filter-panel");
    filterPanel.classList.remove("filter-panel");  
    filterPanel.classList.add("hide");
}

function fireHideDetailButton() {
    const detailPanel = document.getElementById("detail-panel");
    detailPanel.classList.remove("detail-panel");
    detailPanel.classList.add("hide");
}

function fireHideMultieditButton() {
    const detailPanel = document.getElementById("multiedit-panel");
    detailPanel.classList.remove("multiedit-panel");
    detailPanel.classList.add("hide");
}

function fireSaveMultieditButton() {

    const arrayIds = document.getElementById("multiedit-id").value;
    const newStato = document.getElementById("multiedit-stato").value;
    const newRelease = document.getElementById("multiedit-release").value;
    const newNote = document.getElementById("multiedit-note").value;
    const newGitlab = document.getElementById("multiedit-gitlab").value;
    const newBranch = document.getElementById("multiedit-branch").value;
    const newFase = document.getElementById("multiedit-fase").value;
    
    // Cerca e aggiorna gli oggetti corrispondenti solo se i nuovi valori non sono vuoti
    const toEdit = arrayIssue.filter(obj => arrayIds.includes(obj.ID));
    toEdit.forEach(obj => {
        if (newStato !== "") obj.stato = newStato.trim();
        if (newGitlab !== "") obj.gitlab = newGitlab.trim();
        if (newBranch !== "") obj.branch = newBranch.trim();
        if (newRelease !== "") obj.release = newRelease.trim();   
        if (newNote !== "") obj.note = newNote.trim();
        if (newFase !== "") obj.fase = newFase.trim();
    });

    showSuccess("Dettagli segnalazioni aggiornati con successo.");
    saveInLocalStorage();

    fireHideMultieditButton();
    
    let arraySearchResults = searchIssue(false);

    renderTable(arraySearchResults);
}


function fireSaveDetailButton() {
   
    const updatedIssue = {
        "ID": document.getElementById("detail-id").value,
        "stato": document.getElementById("detail-stato").value,
        "release": document.getElementById("detail-release").value,
        "note": document.getElementById("detail-note").value,
        "gitlab": document.getElementById("detail-gitlab").value,
        "branch": document.getElementById("detail-branch").value,
        "fase": document.getElementById("detail-fase").value
    };

    const index = arrayIssue.findIndex(obj => obj["ID"] === updatedIssue["ID"]);
    if (index !== -1) {
        arrayIssue[index].stato = updatedIssue.stato;
        arrayIssue[index].release = updatedIssue.release;
        arrayIssue[index].note = updatedIssue.note;
        arrayIssue[index].gitlab = updatedIssue.gitlab;
        arrayIssue[index].branch = updatedIssue.branch;
        arrayIssue[index].fase = updatedIssue.fase;

        showSuccess("Dettagli segnalazione aggiornati con successo.");
        saveInLocalStorage();
    } else {
        showWarn("Segnalazione non trovata.");
    }

    fireHideDetailButton();

    let arraySearchResults = searchIssue(false);

    renderTable(arraySearchResults);
}

function fireMergeExcelButton() {
    const fileInput = document.getElementById('merge-input');
    const file = fileInput.files[0];
    if (!file) return;
    
    arrayIssue.forEach(obj => {
        obj.checked = false;
    });
    checkedAll = false;
    mergeExcel(file);

    document.getElementById('merge-input').value = ""; // Reset del file input

}



function fireImportNewExcelButton() {

    const fileInput = document.getElementById('importexcel-input');
    const file = fileInput.files[0];
    if (!file) return;

    // Verifica se il file e' gia' stato caricato
    if (arrayIssue.some(f => f.file === file.name)) {
        showWarn("Il file " + file.name + " e' gia' stato caricato.");
        return;
    }

    arrayIssue.forEach(obj => {
        obj.checked = false;
    });
    checkedAll = false;

    parseExcel(file);

    document.getElementById('importexcel-input').value = ""; // Reset del file input

    showSuccess("File " + file.name + " caricato con successo.");

}


function checkIssueById(id, checked) {
    const index = arrayIssue.findIndex(obj => obj["ID"] === id);
    if (index !== -1) {
        arrayIssue[index].checked = checked;
    }

}

function checkAllIssues(checked) { 
    let arrayIssueTemp = searchIssue(false);
    arrayIssueTemp.forEach(obj => {
        obj.checked = checked;
    });
    checkedAll = checked;
    renderTable(arrayIssueTemp);
}


function showAlert(message) {
    const alertDiv = document.getElementById("alert");
    alertDiv.classList.remove("success");
    alertDiv.classList.remove("info");
    alertDiv.classList.remove("warn");

    alertDiv.innerHTML = `<span class="closebtn" onclick="this.parentElement.classList.add('hide')">&times;</span> <span><strong>Danger! </strong>${message}</span>`;
    alertDiv.classList.remove("hide");

    setTimeout(function () {
        alertDiv.classList.add("hide");
    }, 5000);
}

function showSuccess(message) {
    const alertDiv = document.getElementById("alert");
    alertDiv.classList.remove("info");
    alertDiv.classList.remove("warn");
    alertDiv.classList.add("success");
    
    alertDiv.innerHTML = `<span class="closebtn" onclick="this.parentElement.classList.add('hide')">&times;</span> <span><strong>Success! </strong>${message}</span>`;
    alertDiv.classList.remove("hide");

    setTimeout(function () {
        alertDiv.classList.add("hide");
    }, 5000);
}

function showWarn(message) {
    const alertDiv = document.getElementById("alert");
    alertDiv.classList.remove("info");
    alertDiv.classList.remove("success");
    alertDiv.classList.add("warn");

    alertDiv.innerHTML = `<span class="closebtn" onclick="this.parentElement.classList.add('hide')">&times;</span> <span><strong>Warning! </strong>${message}</span>`;
    alertDiv.classList.remove("hide");

    setTimeout(function () {
        alertDiv.classList.add("hide");
    }, 5000);
}

function showInfo(message) {
    const alertDiv = document.getElementById("alert");
    alertDiv.classList.remove("warn");
    alertDiv.classList.remove("success");
    alertDiv.classList.add("info");

    alertDiv.innerHTML = `<span class="closebtn" onclick="this.parentElement.classList.add('hide')">&times;</span> <span><strong>Info! </strong>${message}</span>`;
    alertDiv.classList.remove("hide");

    setTimeout(function () {
        alertDiv.classList.add("hide");
    }, 5000);
}


function generateID(obj) {
    return obj.vulnID + "_" + obj.line;
}

function saveInLocalStorage() {
    localStorage.setItem('arrayIssue', JSON.stringify(arrayIssue));
    localStorage.setItem('databaseName', databaseName);

    localStorage.setItem('critical', critical);
    localStorage.setItem('high', high);     
    localStorage.setItem('medium', medium);
    localStorage.setItem('low', low);
    localStorage.setItem('information', information);
}

function showLoading() {
    document.getElementById('loading-overlay').classList.remove('hide');
}

function hideLoading() {
    document.getElementById('loading-overlay').classList.add('hide');
}

function fireSelectAllCheckboxesAdvancedSearch() {
    // Seleziona tutti i checkbox nei filtri avanzati
    const checkboxes = document.querySelectorAll('.files-filter, .stato-filter, .severity-filter');
    checkboxes.forEach(checkbox => checkbox.checked = true);
}

function fireDeselectAllCheckboxesAdvancedSearch() {
    // Deseleziona tutti i checkbox nei filtri avanzati
    const checkboxes = document.querySelectorAll('.files-filter, .stato-filter, .severity-filter');
    checkboxes.forEach(checkbox => checkbox.checked = false);
}

function fireSelectAllHeaderfilters() {
    // Seleziona tutti i checkbox nei filtri di header
    const checkboxes = document.querySelectorAll('.header-filter-checkbox');
    checkboxes.forEach(checkbox => checkbox.checked = true);
}


function fireDeselectAllHeaderfilters() {
    // Deseleziona tutti i checkbox nei filtri di header
    const checkboxes = document.querySelectorAll('.header-filter-checkbox');
    checkboxes.forEach(checkbox => checkbox.checked = false);
}


function fireMDButton() {
    let arrayChecked = arrayIssue.filter(elemento => elemento.checked === true);
    if (arrayChecked.length === 0) {
        showWarn("Nessuna segnalazione selezionata");
        return;
    }

    // Delle segnalazioni selezionate calcola il numero di segnalazioni con severity critical, high e medium
    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    arrayChecked.forEach(issue => {
        if (issue.severity == 1) {
            criticalCount++;
        } else if (issue.severity == 2) {
            highCount++;
        } else if (issue.severity == 3) {
            mediumCount++;
        }    
    }); 

    // assegna il numero delle segnalazioni agli input della modale
    document.getElementById("md-critical-count").innerHTML = criticalCount;
    document.getElementById("md-high-count").innerHTML = highCount;
    document.getElementById("md-medium-count").innerHTML = mediumCount;

    // Imposta le configurazioni di base
    document.getElementById("triage-total-time").value = "0.25";
    document.getElementById("fix-critical-time").value = "6";
    document.getElementById("fix-high-time").value = "12";
    document.getElementById("fix-medium-time").value = "20";
    document.getElementById("tasso-reale").value = "60";
    
    // esegue il calcolo iniziale
    fireCalculateMDButton();

    // Mostra la modale
    document.getElementById("md-panel").classList.remove("hide");
    document.getElementById("md-panel").classList.add("md-panel");

}

function fireHideMDButton() {
    document.getElementById("md-panel").classList.add("hide");
    document.getElementById("md-panel").classList.remove("md-panel");
}

function fireCalculateMDButton() {
    // Legge il numero delle segnalazioni dalla modale
    const criticalCount = parseInt(document.getElementById("md-critical-count").innerHTML);
    const highCount = parseInt(document.getElementById("md-high-count").innerHTML);
    const mediumCount = parseInt(document.getElementById("md-medium-count").innerHTML);

    // calcola il tempo di triage dato dalla somma delle segnalazioni * tempo triage
    const triageTotalTime = parseFloat(document.getElementById("triage-total-time").value);
    const triageTotalTimeHours = (criticalCount + highCount + mediumCount) * triageTotalTime;
    const triageTotalTimeMD = triageTotalTimeHours / 8;
    document.getElementById("triage-total-time-hours").innerHTML = triageTotalTimeHours.toFixed(2);
    document.getElementById("triage-total-time-md").innerHTML = triageTotalTimeMD.toFixed(2);

    const tassoReale = parseFloat(document.getElementById("tasso-reale").value) / 100;

    // calcola il tempo di fix per severity critical
    const fixCriticalTime = parseFloat(document.getElementById("fix-critical-time").value); 
    const fixCriticalTimeHours = criticalCount * tassoReale * fixCriticalTime;
    const fixCriticalTimeMD = fixCriticalTimeHours / 8;
    document.getElementById("fix-critical-time-hours").innerHTML = fixCriticalTimeHours.toFixed(2);
    document.getElementById("fix-critical-time-md").innerHTML = fixCriticalTimeMD.toFixed(2);

    // calcola il tempo di fix per severity high
    const fixHighTime = parseFloat(document.getElementById("fix-high-time").value); 
    const fixHighTimeHours = highCount * tassoReale * fixHighTime;
    const fixHighTimeMD = fixHighTimeHours / 8;
    document.getElementById("fix-high-time-hours").innerHTML = fixHighTimeHours.toFixed(2);
    document.getElementById("fix-high-time-md").innerHTML = fixHighTimeMD.toFixed(2);

    // calcola il tempo di fix per severity medium
    const fixMediumTime = parseFloat(document.getElementById("fix-medium-time").value);
    const fixMediumTimeHours = mediumCount * tassoReale * fixMediumTime;
    const fixMediumTimeMD = fixMediumTimeHours / 8;
    document.getElementById("fix-medium-time-hours").innerHTML = fixMediumTimeHours.toFixed(2);
    document.getElementById("fix-medium-time-md").innerHTML = fixMediumTimeMD.toFixed(2);

    // calcola il totale ore e md
    const totalHours = triageTotalTimeHours + fixCriticalTimeHours + fixHighTimeHours + fixMediumTimeHours;
    const totalMD = totalHours / 8;
    document.getElementById("total-time-hours").innerHTML = totalHours.toFixed(2) + " ore";
    document.getElementById("total-time-md").innerHTML = totalMD.toFixed(2) + " MD";

}

function getGitLabValue(area, component) {
    // Legge il file gitlab.json presente nella cartella asset e restituisce il valore di gitlab corrispondente all'area e al component passati come parametro.
    // I parametri area e componente possono essere null, in questo caso la funzione deve restituire una stringa vuota. Se non viene trovato nessun valore corrispondente, la funzione deve restituire una stringa vuota.  
       
    // valuta se area e component sono entrambi undefined, null o vuoti, in questo caso restituisce una stringa vuota
    if (area === undefined || area === null) area = "";
    if (component === undefined || component === null) component = "";

    if (area.trim() === "" && component.trim() === "") {
        return "";
    }

    try {
        const entry = repoDB.find(item => 
                (item.area && item.area.toLowerCase() === area.toLowerCase()) || 
                (item.area && item.area.toLowerCase() === component.toLowerCase()) 
                );

        return entry ? entry.gitlab : "";

    } catch (error) {
        console.error("Area: " + area, " Component: " + component);
        showAlert("Errore nella lettura del database GitLab:", error.message);
        return "";
    }
    
}

function getFaseValue(component) {

    // Il parametro componente può essere null, in questo caso la funzione deve restituire una stringa vuota. Se non viene trovato nessun valore corrispondente, la funzione deve restituire una stringa vuota.
    // il campo componente ha questa struttura: it.poste.sdp.bbp.asse.asse008neyg. Occorre isolare l'ultima parte dopo l'ultimo punto e confrontarla con il campo CD_OPE dell'array fasiDB
    
    if (component === undefined || component === null) return "";
    try {
        const lastPart = component.split('.').pop();
        const entry = fasiDB.find(item => lastPart.toLowerCase().includes(item.CD_OPE.toLowerCase()));
        return entry ? entry.CD_OPE : "";
    } catch (error) {
        console.error("Component: " + component);
        showAlert("Errore nella lettura di fasiDB:", error.message);
        return "";
    }
}
