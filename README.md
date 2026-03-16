# KIVO

Login/parol bilan kiriladigan avto-test platformasi. Admin panel orqali savollar bazasi va foydalanuvchilar boshqariladi. Test natijalari saqlanadi.

## Ishga tushirish

1. `npm install`
2. `npm start`
3. Brauzerda `http://localhost:3000` ni oching

## Standart loginlar

- Admin: `admin` / `admin123`
- Foydalanuvchi: `user` / `user123`

## Rollar

- `admin`: hamma huquqlar
- `teacher`: fan bo'yicha test qo'shadi, dars jadvali va yo'qlama
- `student`: test va dars jadvali
- `parent`: biriktirilgan o'quvchining natija/davomati/bahosi

## Admin imkoniyatlari

- Savollar CRUD
- Fanlar CRUD
- Foydalanuvchilar CRUD + bloklash
- Test natijalari ro'yxati
- Statistika (so'nggi 7 kun)

## Foydalanuvchi oqimi

- Savollar bo'yicha javob berish
- Yakuniy natija va xatolar ro'yxati
- Savollar tasodifiy aralashtiriladi
- Javob bitta tanlanadi va yuborilgandan keyin to'g'ri/noto'g'ri ko'rsatiladi

## Rasm yuklash

Admin savol qo'shishda rasm URL yoki fayl yuklashi mumkin. Yuklangan fayllar `public/uploads` ga saqlanadi.

## .env sozlamalari

```
ADMIN_USER=admin
ADMIN_PASS=admin123
USER_USER=user
USER_PASS=user123
SESSION_SECRET=your_secret
```
