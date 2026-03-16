(function () {
  document.body.classList.add("crm-layout");

  // Theme Toggle Logic
  const savedTheme = localStorage.getItem("kivoTheme");
  if (savedTheme === "dark") {
    document.body.classList.add("dark");
  }

  const initFloatingToggle = () => {
    if (document.getElementById("kivo-floating-theme-toggle")) return;

    const btn = document.createElement("button");
    btn.id = "kivo-floating-theme-toggle";
    btn.innerHTML = `<i class="ri-moon-line icon" style="margin:0; font-size: 20px;"></i>`;
    
    // Minimal inline styles; we will add the glass polish in styles.css
    btn.className = "floating-theme-btn";
    
    document.body.appendChild(btn);

    // Set initial icon based on theme
    const updateIcon = () => {
      btn.innerHTML = document.body.classList.contains("dark") 
        ? `<i class="ri-sun-line icon" style="margin:0; font-size: 20px;"></i>` 
        : `<i class="ri-moon-line icon" style="margin:0; font-size: 20px;"></i>`;
    };
    updateIcon();

    btn.addEventListener("click", () => {
      document.body.classList.toggle("dark");
      updateIcon();
      
      if (document.body.classList.contains("dark")) {
        localStorage.setItem("kivoTheme", "dark");
      } else {
        localStorage.setItem("kivoTheme", "light");
      }
    });
  };

  const initFloatingMessages = () => {
    if (!window.location.pathname.startsWith("/teacher")) return;
    if (document.getElementById("kivo-floating-messages")) return;

    const link = document.createElement("a");
    link.id = "kivo-floating-messages";
    link.href = "/teacher/messages";
    link.className = "floating-messages-btn";
    link.setAttribute("aria-label", "Yangi xabarlar");
    link.innerHTML = `<i class="ri-chat-3-line icon" style="margin:0; font-size: 20px;"></i>`;
    const badge = document.createElement("span");
    badge.className = "floating-messages-badge";
    badge.textContent = "";
    badge.style.display = "none";
    link.appendChild(badge);
    document.body.appendChild(link);

    const updateBadge = (count) => {
      const num = Number(count || 0);
      if (!num) {
        badge.style.display = "none";
        badge.textContent = "";
        return;
      }
      badge.style.display = "inline-flex";
      badge.textContent = num > 99 ? "99+" : String(num);
    };

    const fetchCount = () => {
      const lastSeen = localStorage.getItem("teacherMessagesLastSeen");
      const url = lastSeen
        ? `/teacher/messages/count?after=${encodeURIComponent(lastSeen)}`
        : "/teacher/messages/count";
      fetch(url)
        .then((res) => (res.ok ? res.json() : null))
        .then((data) => {
          if (!data) return;
          updateBadge(data.count);
        })
        .catch(() => {});
    };

    fetchCount();
    setInterval(fetchCount, 30000);
  };

  // Run immediately and also wait for DOM if not ready
  if (document.body) {
    initFloatingToggle();
    initFloatingMessages();
  } else {
    document.addEventListener("DOMContentLoaded", () => {
      initFloatingToggle();
      initFloatingMessages();
    });
  }

  // Normalize apostrophes to avoid replacement glyphs in some fonts/encodings
  const normalizeApostrophes = () => {
    const apostrophes = /[\u2018\u2019\u02BC\u02BB\u2032]/g;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach((node) => {
      if (!node.nodeValue) return;
      if (node.parentElement && ["SCRIPT", "STYLE", "TEXTAREA", "INPUT"].includes(node.parentElement.tagName)) {
        return;
      }
      if (apostrophes.test(node.nodeValue)) {
        node.nodeValue = node.nodeValue.replace(apostrophes, "'");
      }
    });
  };

  let cachedBranding = null;

  const hexToRgb = (hex) => {
    const value = String(hex || "").replace("#", "").trim();
    if (value.length !== 6) return null;
    const r = parseInt(value.slice(0, 2), 16);
    const g = parseInt(value.slice(2, 4), 16);
    const b = parseInt(value.slice(4, 6), 16);
    if ([r, g, b].some((v) => Number.isNaN(v))) return null;
    return { r, g, b };
  };

  const shade = (hex, amount) => {
    const rgb = hexToRgb(hex);
    if (!rgb) return null;
    const clamp = (v) => Math.min(255, Math.max(0, v));
    const r = clamp(rgb.r + amount);
    const g = clamp(rgb.g + amount);
    const b = clamp(rgb.b + amount);
    return `#${[r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("")}`;
  };

  const applyBranding = (data) => {
    if (!data) return;
    cachedBranding = data;

    if (data.background_image) {
      document.documentElement.style.setProperty(
        "--site-bg-image",
        `url('${data.background_image}')`
      );
    }

    const useDark = document.body.classList.contains("dark") && data.use_dark_logo === "1";
    const logoLight = data.site_logo || "";
    const logoDark = data.site_logo_dark || "";
    const logoSmallLight = data.site_logo_small || "";
    const logoSmallDark = data.site_logo_small_dark || "";
    const activeLogo = useDark && logoDark ? logoDark : logoLight;
    const activeLogoSmall = useDark && logoSmallDark ? logoSmallDark : logoSmallLight;

    if (activeLogo) {
      document.documentElement.style.setProperty("--site-logo", `url('${activeLogo}')`);
      document.body.classList.add("has-site-logo");
    } else {
      document.body.classList.remove("has-site-logo");
    }

    if (activeLogoSmall) {
      document.documentElement.style.setProperty("--site-logo-small", `url('${activeLogoSmall}')`);
      document.body.classList.add("has-site-logo-small");
    } else {
      document.body.classList.remove("has-site-logo-small");
    }

    if (data.brand_topbar === "1") {
      document.body.classList.add("brand-topbar");
    } else {
      document.body.classList.remove("brand-topbar");
    }

    if (data.brand_cards === "1") {
      document.body.classList.add("brand-cards");
    } else {
      document.body.classList.remove("brand-cards");
    }

    if (data.primary_color) {
      const main = data.primary_color;
      const strong = shade(main, -18) || main;
      const rgb = hexToRgb(main);
      document.documentElement.style.setProperty("--primary", main);
      document.documentElement.style.setProperty("--primary-strong", strong);
      if (rgb) {
        document.documentElement.style.setProperty("--primary-glow", `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.4)`);
      }
    }

    const loginImg = document.querySelector(".login-logo-img");
    if (loginImg) {
      const lightSrc = loginImg.getAttribute("data-logo-light") || "";
      const darkSrc = loginImg.getAttribute("data-logo-dark") || "";
      const desired = useDark && darkSrc ? darkSrc : lightSrc || darkSrc;
      if (desired) loginImg.setAttribute("src", desired);
    }
  };

  // Background + branding logic
  fetch("/settings.json")
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => applyBranding(data))
    .catch(() => {});

  // Mobile nav (hamburger) logic
  const initNav = () => {
    const topbars = document.querySelectorAll(".topbar");
    topbars.forEach((bar) => {
      const toggle = bar.querySelector(".topbar-menu-toggle");
      const actions = bar.querySelector(".top-actions");
      if (!toggle || !actions) return;

      toggle.addEventListener("click", () => {
        bar.classList.toggle("topbar--open");
      });
    });

    window.addEventListener("resize", () => {
      if (window.innerWidth > 900) {
        document
          .querySelectorAll(".topbar.topbar--open")
          .forEach((bar) => bar.classList.remove("topbar--open"));
      }
    });
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initNav);
  } else {
    initNav();
  }

  const initReveal = () => {
    const items = document.querySelectorAll(".reveal");
    if (items.length === 0) return;
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.18, rootMargin: "0px 0px -10% 0px" }
    );
    items.forEach((el) => observer.observe(el));
  };

  const initOnReady = () => {
    initReveal();
    normalizeApostrophes();
    if (window.location.pathname.startsWith("/teacher/messages")) {
      localStorage.setItem("teacherMessagesLastSeen", new Date().toISOString());
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOnReady);
  } else {
    initOnReady();
  }

  const observeTheme = () => {
    const target = document.body;
    if (!target) return;
    let lastDark = target.classList.contains("dark");
    const observer = new MutationObserver(() => {
      const nowDark = target.classList.contains("dark");
      if (nowDark === lastDark) return;
      lastDark = nowDark;
      if (cachedBranding) applyBranding(cachedBranding);
    });
    observer.observe(target, { attributes: true, attributeFilter: ["class"] });
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", observeTheme);
  } else {
    observeTheme();
  }

  const initLivePreview = () => {
    const colorInput = document.querySelector("input[name='primary_color']");
    const picker = document.querySelector("input[name='primary_color_pick']");
    const liveNote = document.querySelector(".settings-live-preview");
    if (!colorInput || !picker) return;

    const applyColor = (val) => {
      const hex = String(val || "").trim();
      if (!/^#[0-9a-fA-F]{6}$/.test(hex)) return;
      const strong = shade(hex, -18) || hex;
      const rgb = hexToRgb(hex);
      document.documentElement.style.setProperty("--primary", hex);
      document.documentElement.style.setProperty("--primary-strong", strong);
      if (rgb) {
        document.documentElement.style.setProperty("--primary-glow", `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.4)`);
      }
      if (liveNote) liveNote.textContent = "Live preview faol";
    };

    const sync = (value, target) => {
      target.value = value;
      applyColor(value);
    };

    picker.addEventListener("input", () => sync(picker.value, colorInput));
    colorInput.addEventListener("input", () => sync(colorInput.value, picker));
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initLivePreview);
  } else {
    initLivePreview();
  }
})();
