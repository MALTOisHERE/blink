'use strict';

// An error whose status and body are meant for the client. Thrown anywhere in a
// handler, answered by the error handler at the end of server.js. Everything
// else that is thrown stays a plain 500.
class HttpError extends Error {
  constructor(status, error, extra = {}) {
    super(error);
    this.status = status;
    this.body   = { error, ...extra };
  }
}

module.exports = { HttpError };
