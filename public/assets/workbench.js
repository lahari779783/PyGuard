const openFile = document.querySelector('#open-file');
const fileInput = document.querySelector('#source-file');
const editor = document.querySelector('#source');
const status = document.querySelector('#file-status');

openFile.hidden = false;
openFile.addEventListener('click', () => fileInput.click());

fileInput.addEventListener('change', async () => {
    const [file] = fileInput.files;
    fileInput.value = '';
    if (!file) return;

    status.hidden = false;
    if (file.size > Number(editor.dataset.maxBytes)) {
        status.textContent = 'Choose a Python file of up to 8 KiB.';
        return;
    }

    try {
        editor.value = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
        status.textContent = `${file.name} loaded. Select Scan code to start.`;
        editor.focus();
    } catch {
        status.textContent = 'Could not read this file as UTF-8.';
    }
});
