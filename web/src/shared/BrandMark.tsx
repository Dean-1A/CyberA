export default function BrandMark() {
  return (
    <img
      className="brand-mark"
      src={`${import.meta.env.BASE_URL}favicon.svg`}
      width={24}
      height={24}
      alt=""
      aria-hidden="true"
    />
  );
}
