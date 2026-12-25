"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.expressJwt = expressJwt;
const jwt_1 = require("./jwt");
function expressJwt(options = {}) {
    return async function (req, res, next) {
        try {
            const auth = req.headers && req.headers.authorization;
            if (!auth)
                throw new Error('No authorization header');
            const parts = String(auth).split(' ');
            if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer')
                throw new Error('Bad authorization header');
            const token = parts[1];
            const payload = await (0, jwt_1.verifyAsync)(token, options.secret, { ...options });
            req.user = payload;
            req.jwtToken = token;
            next();
        }
        catch (err) {
            if (res && typeof res.status === 'function') {
                res.status(401).json({ message: err?.message || 'Unauthorized' });
            }
            else {
                next(err);
            }
        }
    };
}
