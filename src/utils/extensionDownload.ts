export const downloadChromeExtension = () => {
  const link = document.createElement('a');
  link.href = '/spot-the-fake-extension.zip';
  link.download = 'spot-the-fake-extension.zip';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  return true;
};

export const downloadFirefoxExtension = () => {
  alert('Firefox is not supported yet. Download the extension for Chrome or another Chromium browser instead.');
};
