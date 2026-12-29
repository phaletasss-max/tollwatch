'use strict';
// Con --clave, cada pedido lleva además un secreto que solo guarda esta página.
{
  const plain = window.fetch.bind(window);
  window.fetch = (url, o = {}) => plain(url, { ...o, headers: { ...o.headers, 'X-SOC-Page': localStorage.getItem('page') || '' } });
}
