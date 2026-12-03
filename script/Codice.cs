const FOLDER_ID = "1PMSyVq-P_aVafQ2UeteFzV_fkZRWHWw2"; 

function doGet(e) {
  const action = getActionFromRequest(e);

  switch (action) {
    case 'list':
      return getList(e);
    case 'open':
      return open(e);
    case 'close':
      return close(e);
    default:
      return ContentService.createTextOutput(JSON.stringify({
        status: "error",
        message: "Azione GET non supportata"
      })).setMimeType(ContentService.MimeType.JSON);
  }
}

function doPost(e) {
  const action = getActionFromRequest(e);

  switch (action) {
    case 'save':
      return save(e);
    case 'create':
      return create(e);  
    default:
      return ContentService.createTextOutput(JSON.stringify({
        status: "error",
        message: "Azione POST non supportata"
      })).setMimeType(ContentService.MimeType.JSON);
  }
}

function getActionFromRequest(e) {
  const queryAction = e && e.parameter ? e.parameter.action : null;
  if (queryAction) {
    return queryAction;
  }

  try {
    if (e && e.postData && e.postData.contents) {
      const body = JSON.parse(e.postData.contents);
      return body && body.action ? body.action : null;
    }
  } catch (error) {
    // Ignora body non JSON
  }

  return null;
}


function getList(e) {
  const folder = DriveApp.getFolderById(FOLDER_ID);
  const files = folder.getFiles();
  const fileList = [];
  while (files.hasNext()) {
    const file = files.next();
    const name = file.getName();
    if (!name.toLowerCase().endsWith('.sast')) {
      continue;
    }

    fileList.push({
      name: name
    });
  }
  return ContentService.createTextOutput(JSON.stringify({
    status: "success",
    data: fileList
  })).setMimeType(ContentService.MimeType.JSON);

}


function open(e) {
  const encodedName = e && e.parameter ? e.parameter.name : null;
  if (!encodedName) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name mancante"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let fileName;
  try {
    fileName = decodeFileName(encodedName);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!fileName.toLowerCase().endsWith('.sast')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il file richiesto deve avere estensione .sast"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const folder = DriveApp.getFolderById(FOLDER_ID);
  const markerName = fileName + '.open';
  if (folder.getFilesByName(markerName).hasNext()) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Impossibile aprire il file in quanto è già aperto da un altro client"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const files = folder.getFilesByName(fileName);
  if (!files.hasNext()) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "File non trovato"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const content = files.next().getBlob().getDataAsString('UTF-8');
  let jsonContent;
  try {
    jsonContent = JSON.parse(content);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il file non contiene JSON valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  folder.createFile(markerName, '');

  return ContentService.createTextOutput(JSON.stringify({
    status: "success",
    compressed: true,
    dati: compressToBase64(JSON.stringify(jsonContent))
  })).setMimeType(ContentService.MimeType.JSON);
}

function compressToBase64(text) {
  const gzipped = Utilities.gzip(Utilities.newBlob(text, 'application/json', 'dati.json'));
  return Utilities.base64Encode(gzipped.getBytes());
}

// Restituisce il contenuto JSON (stringa) di body.dati, decomprimendolo se body.compressed e' true
function getDatiAsJsonString(body) {
  if (body.compressed === true) {
    if (typeof body.dati !== 'string') {
      throw new Error("dati compressi non validi");
    }
    const blob = Utilities.newBlob(Utilities.base64Decode(body.dati), 'application/x-gzip', 'dati.gz');
    const text = Utilities.ungzip(blob).getDataAsString('UTF-8');
    JSON.parse(text);
    return text;
  }
  return JSON.stringify(body.dati);
}



function create(e) {
  let body;
  try {
    body = JSON.parse(e && e.postData ? e.postData.contents : '');
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Body JSON non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!body || body.action !== 'create' || typeof body.name !== 'string' ||
      !body.name || !Object.prototype.hasOwnProperty.call(body, 'dati')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il body deve contenere action: create, name in Base64 e dati"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let fileName;
  try {
    fileName = decodeFileName(body.name);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!fileName.toLowerCase().endsWith('.sast')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il file richiesto deve avere estensione .sast"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const folder = DriveApp.getFolderById(FOLDER_ID);
  if (folder.getFilesByName(fileName).hasNext()) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Esiste gia' un file con lo stesso nome"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let datiJson;
  try {
    datiJson = getDatiAsJsonString(body);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Dati non validi o non decomprimibili"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  folder.createFile(fileName, datiJson);
  folder.createFile(fileName + ".open", "");

  return ContentService.createTextOutput(JSON.stringify({
    status: "success",
    message: "File creato"
  })).setMimeType(ContentService.MimeType.JSON);
}



function save(e) {
  let body;
  try {
    body = JSON.parse(e && e.postData ? e.postData.contents : '');
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Body JSON non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!body || body.action !== 'save' || typeof body.name !== 'string' ||
      !body.name || !Object.prototype.hasOwnProperty.call(body, 'dati')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il body deve contenere action: save, name in Base64 e dati"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let fileName;
  try {
    fileName = decodeFileName(body.name);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!fileName.toLowerCase().endsWith('.sast')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il file richiesto deve avere estensione .sast"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const folder = DriveApp.getFolderById(FOLDER_ID);
  if (!folder.getFilesByName(fileName + '.open').hasNext()) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Impossibile salvare il file in quanto non risulta aperto"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const files = folder.getFilesByName(fileName);
  if (!files.hasNext()) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "File non trovato"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let datiJson;
  try {
    datiJson = getDatiAsJsonString(body);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Dati non validi o non decomprimibili"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  files.next().setContent(datiJson);

  return ContentService.createTextOutput(JSON.stringify({
    status: "success",
    message: "File salvato"
  })).setMimeType(ContentService.MimeType.JSON);
}

function decodeFileName(encodedName) {
  let base64Name = encodedName.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
  while (base64Name.length % 4 !== 0) {
    base64Name += '=';
  }
  return Utilities.newBlob(Utilities.base64Decode(base64Name)).getDataAsString('UTF-8');
}

function close(e) {
  const encodedName = e && e.parameter ? e.parameter.name : null;
  if (!encodedName) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name mancante"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  let fileName;
  try {
    fileName = decodeFileName(encodedName);
  } catch (error) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Parametro name non valido"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  if (!fileName.toLowerCase().endsWith('.sast')) {
    return ContentService.createTextOutput(JSON.stringify({
      status: "error",
      message: "Il file richiesto deve avere estensione .sast"
    })).setMimeType(ContentService.MimeType.JSON);
  }

  const folder = DriveApp.getFolderById(FOLDER_ID);
  const markers = folder.getFilesByName(fileName + '.open');
  while (markers.hasNext()) {
    markers.next().setTrashed(true);
  }

  return ContentService.createTextOutput(JSON.stringify({
    status: "success",
    message: "File chiuso"
  })).setMimeType(ContentService.MimeType.JSON);
}