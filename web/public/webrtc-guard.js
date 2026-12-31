(function () {
  "use strict";
  // Block WebRTC APIs on NoriPanel-served pages so STUN/TURN cannot disclose the real IP.
  function deny() {
    throw new Error("WebRTC is disabled to prevent IP leaks");
  }
  ["RTCPeerConnection", "webkitRTCPeerConnection", "mozRTCPeerConnection"].forEach(function (name) {
    try {
      Object.defineProperty(window, name, {
        configurable: false,
        get: function () {
          return undefined;
        },
        set: function () {},
      });
    } catch (e) {
      try {
        window[name] = undefined;
      } catch (e2) {}
    }
  });
  try {
    if (navigator.mediaDevices) {
      navigator.mediaDevices.getUserMedia = deny;
      navigator.mediaDevices.getDisplayMedia = deny;
    }
    if (navigator.getUserMedia) navigator.getUserMedia = deny;
    if (navigator.webkitGetUserMedia) navigator.webkitGetUserMedia = deny;
  } catch (e) {}
})();
